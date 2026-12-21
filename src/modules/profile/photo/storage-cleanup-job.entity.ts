import {
  Check,
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

/**
 * Зачем удаляется объект (спека 1.5, «Модель»):
 * - `photo_replaced` — профиль переключился на новое фото, старое не нужно;
 * - `photo_cleared` — фото очищено через `DELETE /users/{id}/photo`;
 * - `orphan_upload` — объект записан, но профиль на него так и не
 *   переключился (транзакция откатилась или процесс упал).
 */
export enum StorageCleanupReason {
  PhotoReplaced = 'photo_replaced',
  PhotoCleared = 'photo_cleared',
  OrphanUpload = 'orphan_upload',
}

/** `queued` → (`succeeded` | `failed`). Повтор после сбоя остаётся `queued`. */
export enum StorageCleanupStatus {
  Queued = 'queued',
  Succeeded = 'succeeded',
  Failed = 'failed',
}

/** Лимит попыток обработчика: после пятого сбоя задание `failed`. */
export const STORAGE_CLEANUP_MAX_ATTEMPTS = 5;

/** Один ключ — одно задание (спека: «встречается не более одного раза»). */
export const STORAGE_CLEANUP_OBJECT_KEY_UNIQUE =
  'UQ_storage_cleanup_jobs_object_key';

/**
 * Таблица `storage_cleanup_jobs` — надёжное удаление объектов хранилища
 * (спека 1.5, «Частичные сбои хранилища»).
 *
 * Зачем таблица, а не просто `storage.delete()` после COMMIT. Удаление —
 * внешний вызов, и он может не удаться (сеть, хранилище недоступно). Если
 * удалять «по месту», сбой оставит объект навсегда (утечка места и данных
 * пользователя), а откатить уже зафиксированный профиль нельзя. Задание
 * создаётся В ТОЙ ЖЕ транзакции, что меняет `photo_key`: либо профиль
 * переключился и задание есть, либо ни того, ни другого. Дальше фоновый
 * обработчик повторяет удаление, пока не получится.
 *
 * Задание описывает один объект и не копирует `users.photo_key` или id
 * пользователя: связь «чей это был объект» не нужна для удаления (BCNF).
 */
@Entity('storage_cleanup_jobs')
@Index(STORAGE_CLEANUP_OBJECT_KEY_UNIQUE, ['objectKey'], { unique: true })
// Выборка обработчика: «queued, срок наступил». Частичный индекс содержит
// только ждущие задания — завершённые его не раздувают.
@Index('IDX_storage_cleanup_jobs_due', ['nextAttemptAt'], {
  where: `"status" = 'queued'`,
})
@Check(
  'CHK_storage_cleanup_jobs_attempts',
  `"attempts" >= 0 AND "attempts" <= ${STORAGE_CLEANUP_MAX_ATTEMPTS}`,
)
@Check(
  'CHK_storage_cleanup_jobs_object_key',
  `"object_key" ~ '^[A-Za-z0-9_-]{1,128}$'`,
)
export class StorageCleanupJob {
  @PrimaryColumn('uuid', {
    primaryKeyConstraintName: 'PK_storage_cleanup_jobs',
  })
  id!: string;

  /** Внутренний ключ объекта. В обычный журнал не пишется — только `id` задания. */
  @Column({ name: 'object_key', type: 'varchar', length: 128 })
  objectKey!: string;

  @Column({
    type: 'enum',
    enum: StorageCleanupReason,
    enumName: 'storage_cleanup_reason',
  })
  reason!: StorageCleanupReason;

  @Column({
    type: 'enum',
    enum: StorageCleanupStatus,
    enumName: 'storage_cleanup_status',
    default: StorageCleanupStatus.Queued,
  })
  status!: StorageCleanupStatus;

  /** Сколько раз обработчик уже пытался удалить объект. */
  @Column({ type: 'smallint', default: 0 })
  attempts!: number;

  /**
   * Когда можно запускать следующий раз. Это СОХРАНЁННОЕ состояние
   * планировщика, а не вычисляемое поле: зависит от времени последнего сбоя,
   * а не только от `attempts`.
   */
  @Column({
    name: 'next_attempt_at',
    type: 'timestamptz',
    default: () => 'now()',
  })
  nextAttemptAt!: Date;

  /** Категория последнего сбоя (`storage_unavailable`) — без URL и ключей. */
  @Column({
    name: 'last_error_code',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  lastErrorCode!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
