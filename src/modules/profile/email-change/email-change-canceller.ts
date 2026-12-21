import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { IsNull, Repository } from 'typeorm';
import { runOnTransactionCommit } from 'typeorm-transactional';

import { AuditLogger } from '@/core/audit/audit-logger';
import { UserDeactivationHook } from '@/modules/users/user-deactivation.hook';
import {
  EmailChangeChallenge,
  EmailChangeConsumedReason,
} from './email-change-challenge.entity';

/**
 * Погашение открытого email challenge решением, которое важнее письма
 * (спека 1.5):
 * - `admin_override` — администратор сменил email напрямую через PATCH.
 *   Иначе пользователь мог бы позже подтвердить старое письмо и тихо
 *   отменить решение администратора;
 * - `user_inactive` — пользователь заблокирован (порт деактивации).
 *
 * Вызывается внутри транзакции изменения профиля: репозиторий подхватывает
 * её через `typeorm-transactional`, и погашение фиксируется вместе с
 * изменением `users`. Строка пользователя к этому моменту уже заблокирована
 * (`lockProfile`), поэтому порядок блокировок «пользователь → challenge»
 * тот же, что у инициации, resend и confirm.
 */
@Injectable()
export class EmailChangeCanceller extends UserDeactivationHook {
  constructor(
    @InjectRepository(EmailChangeChallenge)
    private readonly challenges: Repository<EmailChangeChallenge>,
    private readonly audit: AuditLogger,
  ) {
    super();
  }

  /** Погасить открытый challenge; вернуть его id, если он был. */
  async consumeOpen(
    userId: string,
    reason: EmailChangeConsumedReason,
  ): Promise<string | undefined> {
    const open = await this.challenges.findOne({
      select: { id: true },
      where: { userId, consumedAt: IsNull() },
      lock: { mode: 'pessimistic_write' },
    });
    if (!open) return undefined;
    await this.challenges.update(
      { id: open.id },
      { consumedAt: new Date(), consumedReason: reason },
    );
    return open.id;
  }

  /**
   * Порт деактивации: блокировка гасит открытую смену email.
   *
   * Запись в журнал — только после COMMIT (`runOnTransactionCommit`):
   * если транзакция блокировки откатится (например, 409 last_rbac_manager),
   * погашения не было, и журнал не должен утверждать обратное.
   */
  async onDeactivated(userId: string): Promise<void> {
    const reason = EmailChangeConsumedReason.UserInactive;
    const challengeId = await this.consumeOpen(userId, reason);
    if (!challengeId) return;
    runOnTransactionCommit(() =>
      this.audit.info('email_change.challenge.consumed', {
        challengeId,
        userId,
        reason,
      }),
    );
  }
}
