import { Injectable } from '@nestjs/common';

import { AuditLogger } from '@/core/audit/audit-logger';
import { ownershipDeniedError } from '@/modules/rbac/rbac.errors';

/**
 * Проверка владельца ресурса (спека 1.3, раздел 1.3.4).
 *
 * Порядок внутри защищённой операции:
 * 1. guard: общее право `permission@action` — без него 403 `permission_denied`
 *    одинаково для существующего и вымышленного id;
 * 2. обработчик: загрузить ресурс; нет — 404 (пользователь уже допущен
 *    к поиску ресурсов этого типа, поэтому 404 ничего лишнего не раскрывает);
 * 3. обработчик: `assertOwner(actor, ресурс.ownerId)` — чужой → 403
 *    `ownership_denied`, даже если общее право есть.
 *
 * Это не guard: владелец известен только после чтения ресурса, а ресурс
 * читает обработчик. Первые настоящие потребители — профиль (1.4) и его
 * изменение (1.5).
 */
@Injectable()
export class OwnershipChecker {
  constructor(private readonly audit: AuditLogger) {}

  assertOwner(
    actorUserId: string,
    ownerUserId: string,
    operation: string,
  ): void {
    if (actorUserId === ownerUserId) return;
    this.audit.warn('authz.denied', {
      category: 'ownership_denied',
      operation,
      actorUserId,
    });
    throw ownershipDeniedError();
  }
}
