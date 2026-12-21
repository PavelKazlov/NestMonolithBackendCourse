import { Injectable } from '@nestjs/common';

import { AuditLogger } from '@/core/audit/audit-logger';
import {
  RbacDecision,
  RbacService,
} from '@/modules/rbac/authorization/rbac.service';
import { USERS_PERMISSION } from '@/modules/rbac/rbac.constants';
import {
  authorizationUnavailableError,
  permissionDeniedError,
  RbacUnavailableError,
} from '@/modules/rbac/rbac.errors';

/** Чей профиль затронут: свой или чужой. Пишется в журнал. */
export type ProfileScope = 'self' | 'foreign';

/** Дополнительные действия `users@*_any`, которые проверяет обработчик. */
export type AnyAction = 'read_any' | 'update_any';

/**
 * Проверка дополнительного права `users@read_any` / `users@update_any`
 * ДО поиска цели (спеки 1.4 и 1.5). Общая для чтения и изменения профиля.
 *
 * Глобальный guard уже проверил базовое право маршрута (`users@read` или
 * `users@update`). Здесь — то, что зависит от запроса:
 * - чужой `userId` → нужно `*_any`;
 * - для изменения ещё и поля `email`/`status` в теле PATCH → нужно
 *   `update_any` даже для своего id (спека 1.5: «прямое изменение email
 *   всегда требует users@update_any»).
 *
 * Решение — по актуальному снимку RBAC, не по имени роли и не по JWT.
 * Без права 403 одинаков для существующего и вымышленного id: поиск ещё не
 * выполнялся, и по разнице «403 или 404» нельзя перебирать пользователей.
 */
@Injectable()
export class ProfileAccess {
  constructor(
    private readonly rbac: RbacService,
    private readonly audit: AuditLogger,
  ) {}

  /** Свой профиль или чужой: строгое `===` без преобразований (см. 1.4). */
  scopeOf(actorUserId: string, targetUserId: string): ProfileScope {
    return targetUserId === actorUserId ? 'self' : 'foreign';
  }

  /**
   * Потребовать `users@<action>`. `operation` и `reason` — только для
   * журнала: какая операция и почему понадобилось дополнительное право
   * (`foreign` — чужая цель, `direct_fields` — email/status в PATCH).
   */
  async requireAny(
    actorUserId: string,
    action: AnyAction,
    operation: string,
    reason: 'foreign' | 'direct_fields',
  ): Promise<void> {
    const requirement = { permission: USERS_PERMISSION, action };
    let decision: RbacDecision;
    try {
      decision = await this.rbac.check(actorUserId, requirement);
    } catch (error: unknown) {
      if (!(error instanceof RbacUnavailableError)) throw error;
      // Политику прочитать не удалось → 503, а не 403: «нет права» было бы
      // неправдой, а старый снимок использовать нельзя.
      this.audit.warn('authz.unavailable', {
        category: error.category,
        operation,
        actorUserId,
      });
      throw authorizationUnavailableError();
    }

    if (!decision.allowed) {
      // Отказ ДО поиска: `targetUserId` в записи нет — существование цели
      // не проверялось и не должно угадываться даже по журналу.
      this.audit.warn('authz.denied', {
        category: 'permission_denied',
        operation,
        actorUserId,
        permission: requirement.permission,
        action: requirement.action,
        policyVersion: decision.version,
        scope: reason,
      });
      throw permissionDeniedError();
    }
  }
}
