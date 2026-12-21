import { Injectable } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { Transactional } from 'typeorm-transactional';

import { AuditLogger } from '@/core/audit/audit-logger';
import { ConfigService } from '@/core/config/config.service';
import { PhotoStorage } from '@/core/storage/photo-storage';
import { UserProfileRow, UsersService } from '@/modules/users/users.service';
import { ProfileAccess, ProfileScope } from '../profile-access';
import {
  photoStorageUnavailableError,
  userNotFoundError,
  userStateConflictError,
} from '../profile.errors';
import { SafeProfile, toSafeProfile } from '../safe-profile';
import { EDITABLE_TARGET_STATUSES } from '../update/profile-update.service';
import { CANONICAL_UUID } from '../user-id.pipe';
import { normalizePhoto } from './photo-image';
import { UploadedPhoto } from './photo-upload.reader';
import { StorageCleanupReason } from './storage-cleanup-job.entity';
import { StorageCleanupService } from './storage-cleanup.service';

/**
 * Новый ключ объекта: 16 случайных байт = 128 бит (спека: «не менее 128
 * случайных бит»), в base64url — 22 символа из `[A-Za-z0-9_-]`, проходит
 * `PHOTO_KEY_PATTERN`. В ключе нет ни исходного имени файла, ни `userId`:
 * по ключу нельзя узнать, чей это объект, и нельзя подобрать соседний.
 */
export function generatePhotoKey(): string {
  return randomBytes(16).toString('base64url');
}

/** Исход транзакции переключения или очистки фото. */
type SwitchOutcome =
  | { kind: 'not_found' }
  | { kind: 'state_conflict' }
  | { kind: 'unchanged' }
  | { kind: 'switched'; row: UserProfileRow; cleanupJobId?: string };

/**
 * Замена и очистка фотографии (спека 1.5, 1.3.4–1.3.5).
 *
 * Главное правило: внешнее хранилище и БД не меняются «одновременно» —
 * распределённой транзакции между ними нет. Поэтому порядок выбран так,
 * чтобы любой сбой оставлял однозначное состояние:
 *
 * 1. страховка `orphan_upload` (на случай падения процесса);
 * 2. запись нового объекта под новым ключом; не удалось → 503, профиль
 *    прежний;
 * 3. транзакция: `FOR UPDATE` пользователя, проверка статуса, новый
 *    `photo_key`, снятие страховки, задание удалить старый объект;
 * 4. транзакция откатилась → новый объект удаляем сразу; не вышло —
 *    его через час удалит страховка;
 * 5. после COMMIT профиль уже на новом объекте; удаление старого — дело
 *    фонового обработчика, его сбой ответ не меняет.
 *
 * Профиль ни в один момент не указывает на несуществующий объект и не
 * остаётся без прежнего фото, если новое записать не удалось.
 */
@Injectable()
export class PhotoUpdateService {
  private readonly baseUrl: string;

  constructor(
    private readonly users: UsersService,
    private readonly access: ProfileAccess,
    private readonly storage: PhotoStorage,
    private readonly cleanup: StorageCleanupService,
    private readonly audit: AuditLogger,
    config: ConfigService,
  ) {
    this.baseUrl = config.get('PUBLIC_API_BASE_URL');
  }

  /** `PUT /users/{userId}/photo`. */
  async upload(
    actorUserId: string,
    targetUserId: string,
    readUpload: () => Promise<UploadedPhoto>,
  ): Promise<SafeProfile> {
    const scope = await this.admit(actorUserId, targetUserId, 'upload');
    const report = this.reporter('upload', scope, actorUserId, targetUserId);

    // Тело читается только ПОСЛЕ проверки прав: без `update_any` чужой
    // запрос не тратит ни память на 5 МиБ, ни CPU на декодирование.
    // Ошибки файла (400/413/415) — до поиска цели: они о запросе, а не о ней.
    const upload = await readUpload();
    const webp = await normalizePhoto(upload.bytes, upload.declaredMime);

    if (!CANONICAL_UUID.test(targetUserId)) {
      report('not_found');
      throw userNotFoundError();
    }

    const key = generatePhotoKey();
    const insuranceJobId = await this.cleanup.insure(key);

    const stored = await this.storage.write(key, webp);
    if (stored.kind === 'unavailable') {
      // Объект мог записаться частично — страховку не трогаем, через час
      // обработчик попробует удалить (`not_found` тоже успех).
      report('storage_unavailable');
      throw photoStorageUnavailableError();
    }

    let outcome: SwitchOutcome;
    try {
      outcome = await this.switchInTransaction(
        targetUserId,
        key,
        StorageCleanupReason.PhotoReplaced,
      );
    } catch (error: unknown) {
      await this.discardUpload(key, insuranceJobId);
      throw error;
    }

    if (outcome.kind !== 'switched') {
      await this.discardUpload(key, insuranceJobId);
      return this.fail(outcome.kind, report);
    }
    // Байты, исходное имя, ключ и путь в журнал не попадают.
    report(
      outcome.cleanupJobId ? 'replaced' : 'uploaded',
      outcome.cleanupJobId,
    );
    return toSafeProfile(outcome.row, this.baseUrl);
  }

  /** `DELETE /users/{userId}/photo`. */
  async clear(actorUserId: string, targetUserId: string): Promise<void> {
    const scope = await this.admit(actorUserId, targetUserId, 'clear');
    const report = this.reporter('clear', scope, actorUserId, targetUserId);

    const outcome: SwitchOutcome = CANONICAL_UUID.test(targetUserId)
      ? await this.switchInTransaction(
          targetUserId,
          null,
          StorageCleanupReason.PhotoCleared,
        )
      : { kind: 'not_found' };

    if (outcome.kind === 'not_found' || outcome.kind === 'state_conflict') {
      this.fail(outcome.kind, report);
    }
    // `unchanged`: фото уже не было — 204 без изменения `updatedAt`.
    report(
      outcome.kind === 'switched' ? 'cleared' : 'unchanged',
      outcome.kind === 'switched' ? outcome.cleanupJobId : undefined,
    );
  }

  /**
   * Шаги 3–5 загрузки и логика очистки одной транзакцией:
   * `FOR UPDATE` пользователя → статус → `photo_key` → задание на старый
   * объект. `newKey = null` — очистка.
   */
  @Transactional()
  private async switchInTransaction(
    targetUserId: string,
    newKey: string | null,
    reason: StorageCleanupReason,
  ): Promise<SwitchOutcome> {
    const row = await this.users.lockProfile(targetUserId);
    if (!row) return { kind: 'not_found' };
    if (!EDITABLE_TARGET_STATUSES.has(row.status)) {
      return { kind: 'state_conflict' };
    }
    if (newKey === null && row.photoKey === null) return { kind: 'unchanged' };

    const updated = await this.users.applyProfileChanges(
      targetUserId,
      { photoKey: newKey },
      row.status,
    );
    if (newKey !== null) await this.cleanup.confirmUpload(newKey);
    const cleanupJobId =
      row.photoKey !== null
        ? await this.cleanup.enqueue(row.photoKey, reason)
        : undefined;
    return { kind: 'switched', row: updated, cleanupJobId };
  }

  /**
   * Профиль на новый объект не переключился — удалить его сразу. Не вышло
   * (хранилище недоступно) — страховка остаётся, удалит обработчик.
   */
  private async discardUpload(
    key: string,
    insuranceJobId: string,
  ): Promise<void> {
    const result = await this.storage.delete(key);
    if (result.kind !== 'unavailable') {
      await this.cleanup.markSucceeded(insuranceJobId);
    }
  }

  private async admit(
    actorUserId: string,
    targetUserId: string,
    operation: 'upload' | 'clear',
  ): Promise<ProfileScope> {
    const scope = this.access.scopeOf(actorUserId, targetUserId);
    if (scope === 'foreign') {
      await this.access.requireAny(
        actorUserId,
        'update_any',
        `users.photo.${operation}`,
        'foreign',
      );
    }
    return scope;
  }

  private fail(
    kind: 'not_found' | 'state_conflict' | 'unchanged',
    report: (result: string) => void,
  ): never {
    report(kind);
    throw kind === 'not_found' ? userNotFoundError() : userStateConflictError();
  }

  /** Аудит `users.photo.changed`: кто, чьё, что сделал, итог, id задания. */
  private reporter(
    operation: 'upload' | 'clear',
    scope: ProfileScope,
    actorUserId: string,
    targetUserId: string,
  ): (result: string, cleanupJobId?: string) => void {
    return (result, cleanupJobId) => {
      const fields = {
        operation,
        scope,
        actorUserId,
        targetUserId,
        result,
        cleanupJobId,
      };
      const ok = ['uploaded', 'replaced', 'cleared', 'unchanged'].includes(
        result,
      );
      if (ok) this.audit.info('users.photo.changed', fields);
      else this.audit.warn('users.photo.changed', fields);
    };
  }
}
