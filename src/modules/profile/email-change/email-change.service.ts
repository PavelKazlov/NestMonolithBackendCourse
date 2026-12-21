import { HttpStatus, Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { randomUUID } from 'node:crypto';
import { IsNull, Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { AuditLogger } from '@/core/audit/audit-logger';
import { ConfigService } from '@/core/config/config.service';
import { AppException } from '@/core/errors/app.exception';
import { MailDeliveryError, MailSender } from '@/core/mail/mail-sender';
import { invalidSessionError } from '@/modules/auth/session/session.service';
import { ConfirmationMethod } from '@/modules/auth/registration/registration-challenge.entity';
import { permissionDeniedError } from '@/modules/rbac/rbac.errors';
import { UserStatus } from '@/modules/users/user.entity';
import {
  emailTakenError,
  UserProfileRow,
  UsersService,
} from '@/modules/users/users.service';
import {
  emailChangeAttemptsExhaustedError,
  emailChangeInvalidError,
  emailChangeMailLimitError,
  emailChangeOverriddenError,
  emailChangeTooSoonError,
  emailUnchangedError,
} from '../profile.errors';
import { SafeProfile, toSafeProfile } from '../safe-profile';
import {
  EmailChangeChallenge,
  emailChangeExpiresAt,
  EmailChangeConsumedReason as Reason,
} from './email-change-challenge.entity';
import { buildEmailChangeMail } from './email-change-mail';
import { EmailChangeMailLimiter } from './email-change-mail-limiter';
import { EmailChangeSecrets } from './email-change-secrets';
import {
  EMAIL_CHANGE_MAX_OTP_ATTEMPTS,
  EMAIL_CHANGE_RESEND_COOLDOWN_SECONDS,
  EMAIL_CHANGE_TTL_SECONDS,
} from './email-change.constants';
import type {
  EmailChangeAcceptedResponse,
  EmailChangeConfirmation,
} from './email-change.dto';

/** Имя точки отката вокруг UPDATE email в confirm. */
const EMAIL_SAVEPOINT = 'email_change_update';

/**
 * Исходы транзакций. Как во входе (1.2), транзакция ВОЗВРАЩАЕТ исход, а
 * 400/409/429 бросаются уже после COMMIT. Исключение внутри `@Transactional()`
 * откатило бы `attempts + 1` за неверный код, погашение `attempts_exhausted`
 * или `email_conflict` — и лимит в 5 вводов никогда бы не сработал.
 */
type InvalidReason =
  | 'not_found'
  | 'expired'
  | 'wrong_secret'
  | Reason.Confirmed
  | Reason.Replaced
  | Reason.UserInactive;
type Invalid = {
  kind: 'invalid';
  reason: InvalidReason;
  attempts?: number;
};
type Consumed =
  | Invalid
  | { kind: 'exhausted' }
  | { kind: 'overridden' }
  | { kind: 'conflict' };
type UserInactive = { kind: 'user_inactive' };
type TooSoon = { kind: 'too_soon'; retryAfterSeconds: number };

type StartOutcome =
  | { kind: 'created'; challenge: EmailChangeChallenge; replacedId?: string }
  | { kind: 'unchanged' }
  | { kind: 'taken' }
  | UserInactive
  | TooSoon;
type ResendOutcome =
  | { kind: 'resent'; challenge: EmailChangeChallenge; secret: string }
  | Consumed
  | UserInactive
  | TooSoon;
type ConfirmOutcome =
  | { kind: 'confirmed'; row: UserProfileRow }
  | Consumed
  | UserInactive;

/** Секунд до конца паузы 60 с (0 — пауза прошла). */
function cooldownLeft(challenge: EmailChangeChallenge, now: Date): number {
  const left =
    challenge.lastSentAt.getTime() +
    EMAIL_CHANGE_RESEND_COOLDOWN_SECONDS * 1000 -
    now.getTime();
  return left > 0 ? Math.ceil(left / 1000) : 0;
}

/**
 * Смена email самим пользователем (спека 1.5, 1.3.2–1.3.3).
 *
 * Три операции, все только для Self:
 * - `start`   — создать challenge и отправить OTP/ссылку на НОВЫЙ адрес;
 * - `resend`  — новый секрет того же способа для того же challenge;
 * - `confirm` — проверить секрет и атомарно сменить email.
 *
 * Challenge доказывает доступ к новому ящику, но НЕ личность. Поэтому
 * confirm — защищённая операция: access JWT, актуальный `active`,
 * `users@update` и `userId === sub`. Самодостаточного подтверждения по
 * одной ссылке нет — украденное письмо без сессии бесполезно.
 *
 * Порядок блокировок во всех операциях (и в PATCH, и в удалении 1.6)
 * один: сначала строка пользователя, затем challenge.
 */
@Injectable()
export class EmailChangeService {
  private readonly baseUrl: string;
  private readonly method: ConfirmationMethod;
  private readonly confirmUrl: string;

  constructor(
    @InjectRepository(EmailChangeChallenge)
    private readonly challenges: Repository<EmailChangeChallenge>,
    private readonly users: UsersService,
    private readonly secrets: EmailChangeSecrets,
    private readonly limiter: EmailChangeMailLimiter,
    private readonly mail: MailSender,
    private readonly audit: AuditLogger,
    config: ConfigService,
  ) {
    this.baseUrl = config.get('PUBLIC_API_BASE_URL');
    // Способ выбирает СЕРВЕР; клиент `method` не передаёт.
    this.method =
      config.get('EMAIL_CHANGE_METHOD') === 'magic_link'
        ? ConfirmationMethod.MagicLink
        : ConfirmationMethod.Otp;
    this.confirmUrl = config.get('EMAIL_CHANGE_CONFIRM_URL')!;
  }

  // ───────────────────────────── start ────────────────────────────────

  /** `POST /users/{userId}/email-change` → 202. */
  async start(
    actorUserId: string,
    targetUserId: string,
    newEmail: string,
  ): Promise<EmailChangeAcceptedResponse> {
    this.requireSelf(actorUserId, targetUserId, 'start');
    this.checkMailLimit(actorUserId, 'start');

    const now = new Date();
    const secret = this.secrets.generate(this.method);
    const outcome = await this.startInTransaction(
      actorUserId,
      newEmail,
      secret,
      now,
    );
    const base = { userId: actorUserId };

    switch (outcome.kind) {
      case 'user_inactive':
        this.audit.warn('email_change.start.failed', {
          ...base,
          reason: 'user_inactive',
        });
        throw invalidSessionError();
      case 'unchanged':
        this.audit.warn('email_change.start.failed', {
          ...base,
          reason: 'email_unchanged',
        });
        throw emailUnchangedError();
      case 'taken':
        // Предварительная проверка: только «лучший ответ». Окончательно
        // гонку решает уникальный индекс при confirm.
        this.audit.warn('email_change.start.failed', {
          ...base,
          reason: 'email_taken',
        });
        throw emailTakenError();
      case 'too_soon':
        return this.failTooSoon('start', base, outcome.retryAfterSeconds);
      case 'created':
        break;
    }

    const { challenge, replacedId } = outcome;
    // В журнале — challengeId и способ, но не адрес назначения (спека 1.5).
    this.audit.info('email_change.challenge.created', {
      ...base,
      challengeId: challenge.id,
      method: challenge.method,
      replacedChallengeId: replacedId,
    });
    await this.deliver(challenge, secret, 'start');
    return {
      confirmationRequired: true,
      method: challenge.method,
      challengeId: challenge.id,
      expiresInSeconds: EMAIL_CHANGE_TTL_SECONDS,
      resendAfterSeconds: EMAIL_CHANGE_RESEND_COOLDOWN_SECONDS,
    };
  }

  /**
   * Шаги 3–5 инициации: заблокировать пользователя, затем его открытый
   * challenge; проверить текущее состояние; погасить прежний как
   * `replaced` и создать новый. Два параллельных запроса выстроятся в
   * очередь на строке пользователя: второй увидит свежий `last_sent_at`
   * первого и получит 429 — писем не будет два.
   */
  @Transactional()
  private async startInTransaction(
    userId: string,
    newEmail: string,
    secret: string,
    now: Date,
  ): Promise<StartOutcome> {
    const user = await this.users.lockForAuth(userId);
    if (user?.status !== UserStatus.Active) return { kind: 'user_inactive' };
    if (user.email === newEmail) return { kind: 'unchanged' };
    if (await this.users.isEmailTaken(newEmail)) return { kind: 'taken' };

    const open = await this.challenges.findOne({
      where: { userId, consumedAt: IsNull() },
      lock: { mode: 'pessimistic_write' },
    });
    if (open) {
      const left = cooldownLeft(open, now);
      if (left > 0) return { kind: 'too_soon', retryAfterSeconds: left };
      // Сначала гасим, потом вставляем: иначе частичный уникальный индекс
      // «один открытый challenge» не пропустит вторую открытую строку.
      await this.consume(open.id, Reason.Replaced, now);
    }

    // id до INSERT: он входит в данные HMAC.
    const id = randomUUID();
    const challenge = this.challenges.create({
      id,
      userId,
      newEmail,
      method: this.method,
      secretHash: this.secrets.hash(this.method, id, secret),
      lastSentAt: now,
      attempts: 0,
      consumedAt: null,
      consumedReason: null,
    });
    await this.challenges.insert(challenge);
    return { kind: 'created', challenge, replacedId: open?.id };
  }

  // ───────────────────────────── resend ───────────────────────────────

  /** `POST /users/{userId}/email-change/resend` → 202. */
  async resend(
    actorUserId: string,
    targetUserId: string,
    challengeId: string,
  ): Promise<EmailChangeAcceptedResponse> {
    this.requireSelf(actorUserId, targetUserId, 'resend');
    this.checkMailLimit(actorUserId, 'resend');

    const now = new Date();
    const outcome = await this.resendInTransaction(
      actorUserId,
      challengeId.toLowerCase(),
      now,
    );
    const base = { userId: actorUserId, challengeId };

    if (outcome.kind === 'too_soon') {
      return this.failTooSoon('resend', base, outcome.retryAfterSeconds);
    }
    if (outcome.kind !== 'resent') {
      return this.failConsumed('email_change.resend.failed', base, outcome);
    }

    this.audit.info('email_change.challenge.resent', {
      ...base,
      method: outcome.challenge.method,
    });
    await this.deliver(outcome.challenge, outcome.secret, 'resend');
    return {
      confirmationRequired: true,
      method: outcome.challenge.method,
      challengeId: outcome.challenge.id,
      expiresInSeconds: EMAIL_CHANGE_TTL_SECONDS,
      resendAfterSeconds: EMAIL_CHANGE_RESEND_COOLDOWN_SECONDS,
    };
  }

  /**
   * Логика resend: пользователь → challenge (по `challengeId` И `user_id`:
   * чужой challenge для нас «не найден»), погашенные → 400/409/429, пауза
   * 60 с, новый секрет того же способа + новое `last_sent_at` + `attempts = 0`
   * одним UPDATE. Старый код сразу перестаёт подходить. Просрочка resend не
   * запрещает: для того он и нужен.
   */
  @Transactional()
  private async resendInTransaction(
    userId: string,
    challengeId: string,
    now: Date,
  ): Promise<ResendOutcome> {
    const user = await this.users.lockForAuth(userId);
    const challenge = await this.challenges.findOne({
      where: { id: challengeId, userId },
      lock: { mode: 'pessimistic_write' },
    });
    if (!challenge) return { kind: 'invalid', reason: 'not_found' };

    const consumed = consumedOutcome(challenge);
    if (consumed) return consumed;

    if (user?.status !== UserStatus.Active) {
      await this.consume(challenge.id, Reason.UserInactive, now);
      return { kind: 'user_inactive' };
    }

    const left = cooldownLeft(challenge, now);
    if (left > 0) return { kind: 'too_soon', retryAfterSeconds: left };

    const secret = this.secrets.generate(challenge.method);
    const update = {
      secretHash: this.secrets.hash(challenge.method, challenge.id, secret),
      lastSentAt: now,
      attempts: 0,
    };
    await this.challenges.update({ id: challenge.id }, update);
    return { kind: 'resent', challenge: { ...challenge, ...update }, secret };
  }

  // ───────────────────────────── confirm ──────────────────────────────

  /** `POST /users/{userId}/email-change/confirm` → 200 safe profile. */
  async confirm(
    actorUserId: string,
    targetUserId: string,
    input: EmailChangeConfirmation,
  ): Promise<SafeProfile> {
    this.requireSelf(actorUserId, targetUserId, 'confirm');

    const outcome = await this.confirmInTransaction(
      actorUserId,
      input,
      new Date(),
    );
    const base = {
      userId: actorUserId,
      challengeId: input.challengeId,
      method: input.method,
    };

    if (outcome.kind === 'confirmed') {
      this.audit.info('email_change.challenge.confirmed', base);
      // Имя поля — да, старый и новый адрес — нет.
      this.audit.info('users.profile.updated', {
        actorUserId,
        targetUserId,
        scope: 'self',
        fields: ['email'],
        changed: ['email'],
        result: 'updated',
      });
      return toSafeProfile(outcome.row, this.baseUrl);
    }
    return this.failConsumed('email_change.confirm.failed', base, outcome);
  }

  /**
   * Шаги 2–10 confirm одной транзакцией.
   *
   * Уникальность email решает индекс `UQ_users_email`, а не предварительная
   * проверка: между инициацией и confirm адрес мог занять другой человек.
   * Конфликт ловим через ТОЧКУ ОТКАТА (SAVEPOINT):
   * - ошибка 23505 переводит транзакцию PostgreSQL в состояние «aborted»,
   *   где любая следующая команда падает;
   * - `ROLLBACK TO SAVEPOINT` отменяет только неудачный UPDATE и
   *   возвращает транзакцию в рабочее состояние;
   * - после этого гасим challenge как `email_conflict` и фиксируем — повтор
   *   confirm получит 409 сразу, без бесконечной серии конфликтов.
   */
  @Transactional()
  private async confirmInTransaction(
    userId: string,
    input: EmailChangeConfirmation,
    now: Date,
  ): Promise<ConfirmOutcome> {
    // Шаг 2: пользователь → challenge. Способ из запроса должен совпасть со
    // способом challenge: иначе «токен ссылки» к OTP-challenge засчитался бы
    // как неверный OTP (или наоборот обошёл бы счётчик).
    const user = await this.users.lockForAuth(userId);
    const challenge = await this.challenges.findOne({
      where: { id: input.challengeId, userId, method: input.method },
      lock: { mode: 'pessimistic_write' },
    });
    // Шаг 3.
    if (!challenge) return { kind: 'invalid', reason: 'not_found' };
    const consumed = consumedOutcome(challenge);
    if (consumed) return consumed;

    // Шаг 4: просрочка — 400 без увеличения `attempts`.
    if (now.getTime() >= emailChangeExpiresAt(challenge).getTime()) {
      return { kind: 'invalid', reason: 'expired' };
    }

    // Шаг 5: статус мог смениться после guard'а → погасить, 401.
    if (user?.status !== UserStatus.Active) {
      await this.consume(challenge.id, Reason.UserInactive, now);
      return { kind: 'user_inactive' };
    }

    // Шаги 6–7: HMAC и сравнение за постоянное время.
    if (
      !this.secrets.matches(
        challenge.method,
        challenge.id,
        input.secret,
        challenge.secretHash,
      )
    ) {
      // Неверная ссылка: 400 без счётчика (256 бит не перебрать).
      if (challenge.method === ConfirmationMethod.MagicLink) {
        return { kind: 'invalid', reason: 'wrong_secret' };
      }
      // Неверный OTP: attempts + 1 в этой же транзакции. Пятый неверный
      // ввод ещё получает 400, но гасит challenge; следующий — 429.
      const attempts = challenge.attempts + 1;
      const exhausted = attempts >= EMAIL_CHANGE_MAX_OTP_ATTEMPTS;
      await this.challenges.update(
        { id: challenge.id },
        exhausted
          ? {
              attempts,
              consumedAt: now,
              consumedReason: Reason.AttemptsExhausted,
            }
          : { attempts },
      );
      return { kind: 'invalid', reason: 'wrong_secret', attempts };
    }

    // Шаги 8–9: UPDATE email под уникальным индексом внутри точки отката.
    await this.challenges.query(`SAVEPOINT ${EMAIL_SAVEPOINT}`);
    let row: UserProfileRow;
    try {
      row = await this.users.applyProfileChanges(
        userId,
        { email: challenge.newEmail },
        user.status,
      );
    } catch (error: unknown) {
      if (!(error instanceof AppException && error.code === 'email_taken')) {
        throw error;
      }
      await this.challenges.query(`ROLLBACK TO SAVEPOINT ${EMAIL_SAVEPOINT}`);
      await this.consume(challenge.id, Reason.EmailConflict, now);
      return { kind: 'conflict' };
    }
    await this.challenges.query(`RELEASE SAVEPOINT ${EMAIL_SAVEPOINT}`);

    // Шаг 10: погасить как `confirmed` в той же транзакции.
    await this.consume(challenge.id, Reason.Confirmed, now);
    return { kind: 'confirmed', row };
  }

  // ───────────────────────────── общее ────────────────────────────────

  /**
   * Только Self (спека 1.5, шаг 2 инициации): чужой `userId` → 403 ДО поиска
   * чего-либо. Администратор меняет чужой email прямым PATCH, а не письмом.
   */
  private requireSelf(
    actorUserId: string,
    targetUserId: string,
    operation: 'start' | 'resend' | 'confirm',
  ): void {
    if (actorUserId === targetUserId) return;
    this.audit.warn('authz.denied', {
      category: 'permission_denied',
      operation: `users.email_change.${operation}`,
      actorUserId,
      scope: 'foreign',
    });
    throw permissionDeniedError();
  }

  /** Лимит 5 писем в час (до транзакции: исчерпан — ничего не создаём). */
  private checkMailLimit(userId: string, trigger: 'start' | 'resend'): void {
    const retryAfterSeconds = this.limiter.check(userId);
    if (retryAfterSeconds === null) return;
    this.audit.warn(`email_change.${trigger}.failed`, {
      userId,
      reason: 'mail_limit',
      retryAfterSeconds,
    });
    throw emailChangeMailLimitError(retryAfterSeconds);
  }

  private async consume(id: string, reason: Reason, now: Date): Promise<void> {
    await this.challenges.update(
      { id },
      { consumedAt: now, consumedReason: reason },
    );
  }

  private failTooSoon(
    trigger: 'start' | 'resend',
    fields: Record<string, string>,
    retryAfterSeconds: number,
  ): never {
    this.audit.warn(`email_change.${trigger}.failed`, {
      ...fields,
      reason: 'resend_too_soon',
      retryAfterSeconds,
    });
    throw emailChangeTooSoonError(retryAfterSeconds);
  }

  /**
   * Коды для недействительного challenge (спека 1.5, 1.3.2–1.3.3):
   * - не найден, заменён, подтверждён, `user_inactive`, просрочен, неверный
   *   секрет → 400 (один ответ; подробности — только в журнале);
   * - `attempts_exhausted` → 429;
   * - `admin_override` → 409 `email_change_overridden`;
   * - `email_conflict` → 409 `email_taken`;
   * - пользователь перестал быть `active` → 401 `invalid_session`.
   */
  private failConsumed(
    event: string,
    fields: Record<string, string>,
    outcome: Consumed | UserInactive,
  ): never {
    switch (outcome.kind) {
      case 'invalid':
        this.audit.warn(event, {
          ...fields,
          reason:
            outcome.reason === 'wrong_secret' &&
            outcome.attempts === EMAIL_CHANGE_MAX_OTP_ATTEMPTS
              ? 'attempts_exhausted_now'
              : outcome.reason,
          attempts: outcome.attempts,
        });
        throw emailChangeInvalidError();
      case 'exhausted':
        this.audit.warn(event, { ...fields, reason: 'attempts_exhausted' });
        throw emailChangeAttemptsExhaustedError();
      case 'overridden':
        this.audit.warn(event, { ...fields, reason: 'admin_override' });
        throw emailChangeOverriddenError();
      case 'conflict':
        this.audit.warn(event, { ...fields, reason: 'email_conflict' });
        throw emailTakenError();
      case 'user_inactive':
        this.audit.warn(event, { ...fields, reason: 'user_inactive' });
        throw invalidSessionError();
    }
  }

  /**
   * Письмо — ПОСЛЕ COMMIT: блокировки не держатся, пока SMTP думает, а
   * challenge уже сохранён. Сбой SMTP → 503 с тем, что нужно для resend
   * (`challengeId`, `method`, `retryAfterSeconds`), но без секрета. Секрет
   * живёт только в памяти этого запроса и в письме.
   */
  private async deliver(
    challenge: Pick<
      EmailChangeChallenge,
      'id' | 'userId' | 'method' | 'newEmail'
    >,
    secret: string,
    trigger: 'start' | 'resend',
  ): Promise<void> {
    const fields = {
      userId: challenge.userId,
      challengeId: challenge.id,
      method: challenge.method,
      trigger,
    };
    this.limiter.record(challenge.userId);
    try {
      await this.mail.send(
        buildEmailChangeMail(
          challenge.newEmail,
          challenge.method,
          challenge.id,
          secret,
          this.confirmUrl,
        ),
      );
    } catch (error: unknown) {
      if (!(error instanceof MailDeliveryError)) throw error;
      this.audit.warn('email_change.challenge.send_failed', fields);
      throw new AppException(
        HttpStatus.SERVICE_UNAVAILABLE,
        'mail_delivery_failed',
        'Confirmation email could not be sent, request a new one later',
        {
          confirmationRequired: true,
          method: challenge.method,
          challengeId: challenge.id,
          retryAfterSeconds: EMAIL_CHANGE_RESEND_COOLDOWN_SECONDS,
        },
      );
    }
    this.audit.info('email_change.challenge.sent', fields);
  }
}

/** Погашенный challenge → исход для ответа (см. `failConsumed`). */
function consumedOutcome(challenge: EmailChangeChallenge): Consumed | null {
  switch (challenge.consumedReason) {
    case null:
      return null;
    case Reason.AttemptsExhausted:
      return { kind: 'exhausted' };
    case Reason.AdminOverride:
      return { kind: 'overridden' };
    case Reason.EmailConflict:
      return { kind: 'conflict' };
    default:
      return { kind: 'invalid', reason: challenge.consumedReason };
  }
}
