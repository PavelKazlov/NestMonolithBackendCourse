import {
  Check,
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
} from 'typeorm';

import { ConfirmationMethod } from '@/modules/auth/registration/registration-challenge.entity';
import { User } from '@/modules/users/user.entity';
import {
  EMAIL_CHANGE_MAX_OTP_ATTEMPTS,
  EMAIL_CHANGE_TTL_SECONDS,
} from './email-change.constants';

/**
 * Почему challenge погашен (спека 1.5, «Модель»):
 * - `confirmed` — email изменён;
 * - `replaced` — новая инициация после паузы заменила прежний challenge;
 * - `attempts_exhausted` — пятый неверный OTP;
 * - `email_conflict` — при confirm адрес уже занял другой пользователь
 *   (уникальный индекс `users.email` выбрал другого победителя);
 * - `admin_override` — администратор сменил email напрямую через PATCH, и
 *   старое письмо больше не должно ничего менять;
 * - `user_inactive` — пользователь перестал быть `active`.
 */
export enum EmailChangeConsumedReason {
  Confirmed = 'confirmed',
  Replaced = 'replaced',
  AttemptsExhausted = 'attempts_exhausted',
  EmailConflict = 'email_conflict',
  AdminOverride = 'admin_override',
  UserInactive = 'user_inactive',
}

/** Имя частичного уникального индекса «один непогашенный challenge на пользователя». */
export const EMAIL_CHANGE_OPEN_USER_UNIQUE =
  'UQ_email_change_challenges_open_user';

/**
 * Таблица `email_change_challenges` — подтверждение нового email владельцем
 * (спека 1.5, «Модель»).
 *
 * Устроена как `login_challenges` (1.2), с двумя отличиями:
 * - хранит `new_email` — адрес, который будет записан после подтверждения.
 *   Старый email НЕ копируется: он есть в `users`, и копия нарушила бы
 *   BCNF (факт о пользователе в строке challenge);
 * - две новые причины погашения: `email_conflict` и `admin_override`.
 *
 * Колонки `expires_at` нет: срок = `last_sent_at + 10 минут`. Хранимое
 * `expires_at` зависело бы от другого неключевого поля (нарушение 3NF/BCNF):
 * resend обновил бы одно и мог бы забыть другое.
 */
@Entity('email_change_challenges')
// Один НЕпогашенный challenge на пользователя: частичный уникальный индекс
// действует только среди строк `consumed_at IS NULL`. Он же ускоряет поиск
// открытого challenge по `user_id`.
@Index(EMAIL_CHANGE_OPEN_USER_UNIQUE, ['userId'], {
  unique: true,
  where: '"consumed_at" IS NULL',
})
// Индекс для внешнего ключа: без него удаление пользователя (CASCADE)
// просматривало бы всю таблицу.
@Index('IDX_email_change_challenges_user_id', ['userId'])
@Check(
  'CHK_email_change_challenges_attempts',
  `"attempts" >= 0 AND "attempts" <= ${EMAIL_CHANGE_MAX_OTP_ATTEMPTS}`,
)
// Время и причина погашения появляются только вместе.
@Check(
  'CHK_email_change_challenges_consumed',
  `("consumed_at" IS NULL) = ("consumed_reason" IS NULL)`,
)
// Исчерпанный challenge — ровно 5 неверных вводов (как в 1.2).
@Check(
  'CHK_email_change_challenges_exhausted',
  `"consumed_reason" IS DISTINCT FROM 'attempts_exhausted' OR "attempts" = ${EMAIL_CHANGE_MAX_OTP_ATTEMPTS}`,
)
export class EmailChangeChallenge {
  /**
   * `challengeId` в API и первая часть токена magic link. Генерирует
   * приложение до вставки: id входит в данные HMAC.
   */
  @PrimaryColumn('uuid', {
    primaryKeyConstraintName: 'PK_email_change_challenges',
  })
  id!: string;

  @Column({ name: 'user_id', type: 'uuid' })
  userId!: string;

  @ManyToOne(() => User, { onDelete: 'CASCADE' })
  @JoinColumn({
    name: 'user_id',
    foreignKeyConstraintName: 'FK_email_change_challenges_user_id',
  })
  user?: User;

  /** Нормализованный новый адрес. Уникальности здесь нет: это лишь заявка. */
  @Column({ name: 'new_email', type: 'varchar', length: 254 })
  newEmail!: string;

  /** Способ, выбранный СЕРВЕРОМ при создании; resend его не меняет. */
  @Column({
    type: 'enum',
    enum: ConfirmationMethod,
    enumName: 'email_change_method',
  })
  method!: ConfirmationMethod;

  /** HMAC-SHA256 от OTP или случайного секрета ссылки. */
  @Column({ name: 'secret_hash', type: 'bytea' })
  secretHash!: Buffer;

  /** Время последней отправки. От него считаются TTL и пауза resend. */
  @Column({ name: 'last_sent_at', type: 'timestamptz' })
  lastSentAt!: Date;

  /** Число НЕВЕРНЫХ вводов OTP. К magic link не применяется. */
  @Column({ type: 'smallint', default: 0 })
  attempts!: number;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt!: Date | null;

  @Column({
    name: 'consumed_reason',
    type: 'enum',
    enum: EmailChangeConsumedReason,
    enumName: 'email_change_consumed_reason',
    nullable: true,
  })
  consumedReason!: EmailChangeConsumedReason | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}

/** Момент истечения: вычисляется, а не хранится (см. комментарий к классу). */
export function emailChangeExpiresAt(
  challenge: Pick<EmailChangeChallenge, 'lastSentAt'>,
): Date {
  return new Date(
    challenge.lastSentAt.getTime() + EMAIL_CHANGE_TTL_SECONDS * 1000,
  );
}
