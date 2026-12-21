import { BadRequestException, Injectable } from '@nestjs/common';
import { Transactional } from 'typeorm-transactional';

import { AuditLogger } from '@/core/audit/audit-logger';
import { ConfigService } from '@/core/config/config.service';
import { AppException } from '@/core/errors/app.exception';
import { PolicyWriter } from '@/modules/rbac/policy/policy-writer';
import { UserStatus } from '@/modules/users/user.entity';
import {
  ProfileChanges,
  UserProfileRow,
  UsersService,
} from '@/modules/users/users.service';
import { EmailChangeConsumedReason } from '../email-change/email-change-challenge.entity';
import { EmailChangeCanceller } from '../email-change/email-change-canceller';
import { ProfileAccess } from '../profile-access';
import { userNotFoundError, userStateConflictError } from '../profile.errors';
import { SafeProfile, toSafeProfile } from '../safe-profile';
import { CANONICAL_UUID } from '../user-id.pipe';
import { presentFields, UpdateProfileDto } from './update-profile.dto';

/**
 * Статусы цели, которые редактирование может трогать (спека 1.5, шаг 7).
 * `pending` завершает регистрация, `deleting`/`deleted` — удаление (1.6):
 * редактирование их не обходит и не отменяет.
 */
export const EDITABLE_TARGET_STATUSES: ReadonlySet<UserStatus> = new Set([
  UserStatus.Active,
  UserStatus.Blocked,
]);

/** Исход транзакции PATCH. Ошибки 409 конфликта email и RBAC — исключения. */
type UpdateOutcome =
  | { kind: 'not_found' }
  | { kind: 'state_conflict' }
  | { kind: 'unchanged'; row: UserProfileRow }
  | {
      kind: 'updated';
      row: UserProfileRow;
      changed: string[];
      statusFrom: UserStatus;
      overriddenChallengeId?: string;
    };

/**
 * `PATCH /users/{userId}` (спека 1.5, 1.3.1).
 *
 * На входе уже допущенный запрос: глобальный guard проверил access,
 * `active`, CSRF и `users@update`; ValidationPipe — состав и формат тела.
 * Здесь — правила, которые зависят от цели и полей:
 *
 * 3–5. `users@update_any` ДО поиска: для чужого id и для `email`/`status`
 *      даже в своём профиле. Self без него получает 403 за `email`, а не 400:
 *      поле корректное, запрещено именно действие;
 * 6.   при `status = blocked` — общая блокировка состояния политики, затем
 *      строка пользователя `FOR UPDATE`; нет строки → 404;
 * 7.   цель `pending`/`deleting`/`deleted` → 409;
 * 10.  один UPDATE только изменившихся полей, конфликт email → 409;
 * 11.  прямая смена email гасит открытый email challenge (`admin_override`);
 * 9,12. `active → blocked`: погасить challenge входа и смены email,
 *      проверить, что остался активный носитель `rbac@manage`;
 * 13.  ничего не изменилось → текущий профиль без нового `updatedAt`.
 */
@Injectable()
export class ProfileUpdateService {
  private readonly baseUrl: string;

  constructor(
    private readonly users: UsersService,
    private readonly access: ProfileAccess,
    private readonly policy: PolicyWriter,
    private readonly emailChallenges: EmailChangeCanceller,
    private readonly audit: AuditLogger,
    config: ConfigService,
  ) {
    this.baseUrl = config.get('PUBLIC_API_BASE_URL');
  }

  async update(
    actorUserId: string,
    targetUserId: string,
    dto: UpdateProfileDto,
  ): Promise<SafeProfile> {
    // «Тело содержит от одного до трёх полей»: пустой PATCH — ошибка
    // клиента, а не успешный no-op (иначе опечатка в имени поля, которую
    // всё равно отклонит whitelist, и `{}` выглядели бы по-разному).
    const fields = presentFields(dto);
    if (fields.length === 0) {
      throw new BadRequestException([
        'body must contain at least one of: displayName, email, status',
      ]);
    }

    const scope = this.access.scopeOf(actorUserId, targetUserId);
    const direct = dto.email !== undefined || dto.status !== undefined;
    if (scope === 'foreign' || direct) {
      await this.access.requireAny(
        actorUserId,
        'update_any',
        'users.update',
        scope === 'foreign' ? 'foreign' : 'direct_fields',
      );
    }

    const base = { actorUserId, targetUserId, scope, fields };
    let outcome: UpdateOutcome;
    try {
      // Не канонический UUID не совпадёт ни с одной строкой (см. 1.4).
      outcome = CANONICAL_UUID.test(targetUserId)
        ? await this.updateInTransaction(targetUserId, dto)
        : { kind: 'not_found' };
    } catch (error: unknown) {
      // 409 email_taken или last_rbac_manager: транзакция откатилась целиком.
      if (error instanceof AppException) {
        this.audit.warn('users.profile.updated', {
          ...base,
          result: error.code,
        });
      }
      throw error;
    }

    switch (outcome.kind) {
      case 'not_found':
        this.audit.warn('users.profile.updated', {
          ...base,
          result: 'not_found',
        });
        throw userNotFoundError();
      case 'state_conflict':
        this.audit.warn('users.profile.updated', {
          ...base,
          result: 'state_conflict',
        });
        throw userStateConflictError();
      case 'unchanged':
        this.audit.info('users.profile.updated', {
          ...base,
          result: 'unchanged',
        });
        return toSafeProfile(outcome.row, this.baseUrl);
      case 'updated':
        // Имена полей — да, значения (старые и новые) — нет (спека 1.5, 1.5).
        this.audit.info('users.profile.updated', {
          ...base,
          changed: outcome.changed,
          result: 'updated',
        });
        if (outcome.changed.includes('status')) {
          this.audit.info('users.status.changed', {
            actorUserId,
            targetUserId,
            from: outcome.statusFrom,
            to: outcome.row.status,
          });
        }
        if (outcome.overriddenChallengeId) {
          this.audit.info('email_change.challenge.consumed', {
            challengeId: outcome.overriddenChallengeId,
            userId: targetUserId,
            reason: EmailChangeConsumedReason.AdminOverride,
          });
        }
        return toSafeProfile(outcome.row, this.baseUrl);
    }
  }

  /**
   * Шаги 6–13 одной транзакцией. Исключение (409) откатывает всё: и UPDATE,
   * и погашение challenge, и смену статуса.
   */
  @Transactional()
  private async updateInTransaction(
    targetUserId: string,
    dto: UpdateProfileDto,
  ): Promise<UpdateOutcome> {
    // Шаг 6. Сначала общая блокировка политики, потом пользователь — тот же
    // порядок, что у административных транзакций RBAC (нет deadlock).
    // Берём её только при блокировке: обычные правки имени не встают
    // в очередь с администрированием политики.
    if (dto.status === UserStatus.Blocked) {
      await this.policy.lockPolicyState();
    }
    const row = await this.users.lockProfile(targetUserId);
    if (!row) return { kind: 'not_found' };
    // Шаг 7.
    if (!EDITABLE_TARGET_STATUSES.has(row.status)) {
      return { kind: 'state_conflict' };
    }

    // Шаг 13: в UPDATE идут только поля, чьё нормализованное значение
    // отличается от текущего. Совпало всё — no-op без нового `updatedAt`.
    const changes = diff(row, dto);
    const changed = Object.keys(changes);
    if (changed.length === 0) return { kind: 'unchanged', row };

    // Шаги 10 и 12 (обработчики деактивации вызывает `UsersService`).
    const updated = await this.users.applyProfileChanges(
      targetUserId,
      changes,
      row.status,
    );

    // Шаг 11.
    const overriddenChallengeId =
      changes.email !== undefined
        ? await this.emailChallenges.consumeOpen(
            targetUserId,
            EmailChangeConsumedReason.AdminOverride,
          )
        : undefined;

    // Шаг 9. Инвариант проверяется по ИТОГУ транзакции (статус уже
    // `blocked`); нарушение → 409 и откат всего выше.
    if (
      row.status === UserStatus.Active &&
      changes.status === UserStatus.Blocked
    ) {
      await this.policy.assertManagerRemains();
    }

    return {
      kind: 'updated',
      row: updated,
      changed,
      statusFrom: row.status,
      overriddenChallengeId,
    };
  }
}

/** Только поля, которые реально меняются. */
function diff(row: UserProfileRow, dto: UpdateProfileDto): ProfileChanges {
  const changes: ProfileChanges = {};
  if (dto.displayName !== undefined && dto.displayName !== row.displayName) {
    changes.displayName = dto.displayName;
  }
  if (dto.email !== undefined && dto.email !== row.email) {
    changes.email = dto.email;
  }
  if (dto.status !== undefined && dto.status !== row.status) {
    changes.status = dto.status;
  }
  return changes;
}
