import { AuditLogger } from '@/core/audit/audit-logger';

export type RbacEntityType = 'role' | 'permission' | 'grant' | 'user_roles';
export type RbacOperation = 'create' | 'replace' | 'delete';

/**
 * Аудит успешного административного изменения (спека 1.1, раздел 1.5):
 * кто (`actorUserId`), что сделал (`operation`), с какой сущностью
 * (`entityType`, `entityId`), какая стала версия политики и результат.
 *
 * Чего здесь НЕТ намеренно: `description`, тела запроса и снимка политики.
 * Описание — свободный текст администратора, туда могут попасть чьи-то
 * данные; а по id и версии всё остальное восстанавливается из БД.
 *
 * Пишется после COMMIT: запись «изменено» не должна появиться для
 * транзакции, которая потом откатилась.
 */
export function auditPolicyChange(
  audit: AuditLogger,
  fields: {
    actorUserId: string;
    entityType: RbacEntityType;
    operation: RbacOperation;
    entityId: string;
    policyVersion: number;
  },
): void {
  audit.info(`rbac.${fields.entityType}.${fields.operation}`, {
    ...fields,
    result: 'success',
  });
}
