import { Injectable, Logger } from '@nestjs/common';
import { Interval } from '@nestjs/schedule';
import { InjectRepository } from '@nestjs/typeorm';
import { randomUUID } from 'node:crypto';
import { LessThanOrEqual, Repository } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { PhotoStorage } from '@/core/storage/photo-storage';
import { UsersService } from '@/modules/users/users.service';
import {
  STORAGE_CLEANUP_MAX_ATTEMPTS,
  StorageCleanupJob,
  StorageCleanupReason,
  StorageCleanupStatus,
} from './storage-cleanup-job.entity';

/** Пауза между попытками после сбоя: одна минута (спека 1.5, 1.6). */
export const STORAGE_CLEANUP_RETRY_DELAY_MS = 60_000;

/**
 * Через сколько неподтверждённая загрузка считается «сиротой» (спека 1.5:
 * «неподтверждённые объекты старше одного часа»). Час с запасом покрывает
 * самый медленный запрос загрузки, поэтому объект, на который профиль вот-вот
 * переключится, не будет удалён.
 */
export const ORPHAN_UPLOAD_GRACE_MS = 3_600_000;

/** Сколько заданий обработчик берёт за один проход. */
const BATCH_SIZE = 20;

/**
 * Задания очистки хранилища и их фоновый обработчик (спека 1.5,
 * «Частичные сбои хранилища», раздел 1.6).
 *
 * Как устроено:
 * - `enqueue` вызывается В ТРАНЗАКЦИИ, которая меняет `photo_key`:
 *   задание удалить старый объект появляется атомарно с переключением;
 * - `insure` вызывается ДО записи нового объекта, отдельно от транзакции
 *   профиля: это «страховка» `orphan_upload` со сроком через час. Если
 *   профиль переключится, `confirmUpload` удалит её в той же транзакции.
 *   Если процесс упадёт между записью объекта и транзакцией, страховка
 *   останется, и через час обработчик удалит объект-сироту. Так хранилищу
 *   не нужен листинг объектов, и подход работает с любым адаптером;
 * - `runDue` раз в минуту берёт `queued` задания с наступившим сроком.
 *
 * Удаление идемпотентно: `not_found` — тоже успех. Значит, два
 * экземпляра приложения, случайно взявшие одно задание, ничего не сломают,
 * и отдельная аренда (lease) заданий не нужна (спека 1.5).
 */
@Injectable()
export class StorageCleanupService {
  private readonly logger = new Logger(StorageCleanupService.name);
  /** Не запускать второй проход, пока первый не закончился. */
  private running = false;

  constructor(
    @InjectRepository(StorageCleanupJob)
    private readonly jobs: Repository<StorageCleanupJob>,
    private readonly storage: PhotoStorage,
    private readonly users: UsersService,
    private readonly audit: AuditLogger,
  ) {}

  /** Задание удалить объект сразу (в транзакции смены `photo_key`). */
  async enqueue(
    objectKey: string,
    reason: StorageCleanupReason,
  ): Promise<string> {
    return this.insert(objectKey, reason, new Date());
  }

  /** Страховка до записи нового объекта: срок наступит через час. */
  async insure(objectKey: string): Promise<string> {
    return this.insert(
      objectKey,
      StorageCleanupReason.OrphanUpload,
      new Date(Date.now() + ORPHAN_UPLOAD_GRACE_MS),
    );
  }

  /** Профиль переключился на объект — страховка больше не нужна. */
  async confirmUpload(objectKey: string): Promise<void> {
    await this.jobs.delete({
      objectKey,
      reason: StorageCleanupReason.OrphanUpload,
    });
  }

  /** Объект уже удалён по месту (откат загрузки) — закрыть задание. */
  async markSucceeded(jobId: string): Promise<void> {
    await this.jobs.update(
      { id: jobId, status: StorageCleanupStatus.Queued },
      { status: StorageCleanupStatus.Succeeded, lastErrorCode: null },
    );
  }

  private async insert(
    objectKey: string,
    reason: StorageCleanupReason,
    nextAttemptAt: Date,
  ): Promise<string> {
    const id = randomUUID();
    await this.jobs.insert({
      id,
      objectKey,
      reason,
      status: StorageCleanupStatus.Queued,
      attempts: 0,
      nextAttemptAt,
      lastErrorCode: null,
    });
    // В журнал — id задания, не ключ объекта (спека 1.5, раздел 1.5).
    this.audit.info('storage.cleanup.queued', { jobId: id, reason });
    return id;
  }

  /** Фоновый проход раз в минуту. Ошибки пишутся в лог и не роняют процесс. */
  @Interval(STORAGE_CLEANUP_RETRY_DELAY_MS)
  async runDue(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      await this.processDue();
    } catch (error: unknown) {
      this.logger.error({ err: error }, 'Storage cleanup pass failed');
    } finally {
      this.running = false;
    }
  }

  /**
   * Один проход: задания `queued` со сроком `next_attempt_at <= now`, по
   * порядку срока. Возвращает число обработанных (для тестов).
   */
  async processDue(now = new Date()): Promise<number> {
    const due = await this.jobs.find({
      where: {
        status: StorageCleanupStatus.Queued,
        nextAttemptAt: LessThanOrEqual(now),
      },
      order: { nextAttemptAt: 'ASC' },
      take: BATCH_SIZE,
    });
    for (const job of due) {
      await this.process(job, now);
    }
    return due.length;
  }

  private async process(job: StorageCleanupJob, now: Date): Promise<void> {
    const attempts = job.attempts + 1;
    const fields = { jobId: job.id, reason: job.reason, attempts };

    // Сирота: удаляем, только если на объект так и не сослался ни один
    // профиль (спека: «не трогая ключи из users.photo_key»).
    if (
      job.reason === StorageCleanupReason.OrphanUpload &&
      (await this.users.isPhotoKeyInUse(job.objectKey))
    ) {
      await this.finish(job, {
        status: StorageCleanupStatus.Succeeded,
        attempts,
      });
      this.audit.info('storage.cleanup.skipped', {
        ...fields,
        cause: 'in_use',
      });
      return;
    }

    const result = await this.storage.delete(job.objectKey);
    if (result.kind !== 'unavailable') {
      await this.finish(job, {
        status: StorageCleanupStatus.Succeeded,
        attempts,
        lastErrorCode: null,
      });
      this.audit.info('storage.cleanup.succeeded', {
        ...fields,
        result: result.kind,
      });
      return;
    }

    // Сбой: повтор через минуту; после пятой попытки — `failed`, и задание
    // остаётся в таблице для разбора человеком.
    const failed = attempts >= STORAGE_CLEANUP_MAX_ATTEMPTS;
    await this.finish(job, {
      status: failed
        ? StorageCleanupStatus.Failed
        : StorageCleanupStatus.Queued,
      attempts,
      lastErrorCode: 'storage_unavailable',
      nextAttemptAt: new Date(now.getTime() + STORAGE_CLEANUP_RETRY_DELAY_MS),
    });
    this.audit.warn(
      failed ? 'storage.cleanup.failed' : 'storage.cleanup.retry',
      {
        ...fields,
        errorCode: 'storage_unavailable',
      },
    );
  }

  /**
   * Условие `status = queued` в UPDATE: если задание успел закрыть кто-то
   * другой (второй экземпляр), мы не перезапишем его итог.
   */
  private async finish(
    job: StorageCleanupJob,
    changes: Partial<StorageCleanupJob>,
  ): Promise<void> {
    await this.jobs.update(
      { id: job.id, status: StorageCleanupStatus.Queued },
      changes,
    );
  }
}
