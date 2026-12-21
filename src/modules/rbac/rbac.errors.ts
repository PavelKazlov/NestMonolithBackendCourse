import { HttpStatus } from '@nestjs/common';

import { AppException } from '@/core/errors/app.exception';

/**
 * Ошибки RBAC и авторизации (спека 1.1, раздел 1.4; спека 1.3, раздел 1.3.1).
 * Коды машиночитаемые: клиент реагирует на `code`, а не на текст.
 *
 * Коды задаёт спека 1.3 (до неё были `forbidden` и `rbac_unavailable`):
 * - 403 `permission_denied` — у активного пользователя нет права;
 * - 403 `ownership_denied` — право есть, но ресурс чужой;
 * - 503 `authorization_unavailable` — решение нельзя принять безопасно.
 *
 * 403 без подробностей: в ответе нет ни ролей пользователя, ни требуемого
 * разрешения, ни признака существования ресурса (спека 1.3.1). Иначе по
 * отказам можно было бы изучить политику или перебрать чужие id.
 */
export const permissionDeniedError = () =>
  new AppException(HttpStatus.FORBIDDEN, 'permission_denied', 'Access denied');

export const ownershipDeniedError = () =>
  new AppException(HttpStatus.FORBIDDEN, 'ownership_denied', 'Access denied');

/**
 * 503: актуальные данные для решения недоступны (пользователи, версия или
 * снимок политики, конфигурация маршрута). Обработчик не выполняется, старый
 * снимок не используется (спека 1.3.1, 1.3.6). Какая именно зависимость
 * упала, клиенту не сообщаем — это пишется в журнал категорией.
 */
export const authorizationUnavailableError = () =>
  new AppException(
    HttpStatus.SERVICE_UNAVAILABLE,
    'authorization_unavailable',
    'Authorization is temporarily unavailable',
  );

/**
 * Внутренняя ошибка «политика недоступна» с категорией для журнала
 * (спека 1.3, раздел 1.5: `rbac_version` или `rbac_snapshot`). Наружу не
 * выходит: guard пишет категорию в аудит и отвечает общим 503.
 */
export class RbacUnavailableError extends Error {
  constructor(readonly category: 'rbac_version' | 'rbac_snapshot') {
    super(`RBAC policy unavailable: ${category}`);
    this.name = 'RbacUnavailableError';
  }
}

const notFound = (code: string, what: string) => () =>
  new AppException(HttpStatus.NOT_FOUND, code, `${what} not found`);

export const roleNotFoundError = notFound('role_not_found', 'Role');
export const permissionNotFoundError = notFound(
  'permission_not_found',
  'Permission',
);
export const grantNotFoundError = notFound('grant_not_found', 'Grant');
export const userNotFoundError = notFound('user_not_found', 'User');

const conflict = (code: string, message: string) => () =>
  new AppException(HttpStatus.CONFLICT, code, message);

export const roleNameTakenError = conflict(
  'role_name_taken',
  'Role name is already taken',
);
export const permissionNameTakenError = conflict(
  'permission_name_taken',
  'Permission name is already taken',
);
export const grantExistsError = conflict(
  'grant_exists',
  'This role already has a grant for this permission',
);
export const roleInUseError = conflict(
  'role_in_use',
  'Role has grants or assigned users',
);
export const permissionInUseError = conflict(
  'permission_in_use',
  'Permission is granted to roles',
);
export const lastManagerError = conflict(
  'last_rbac_manager',
  'The change would leave no user with rbac@manage',
);

/**
 * 409: из разрешения удаляются действия, которые входят в конкретные
 * назначения. Имена действий — данные администратора, а не секрет,
 * поэтому их можно вернуть: так понятно, какие назначения поправить.
 */
export const actionInUseError = (actions: string[]) =>
  new AppException(
    HttpStatus.CONFLICT,
    'action_in_use',
    'Actions are used by explicit grants',
    { actions },
  );

/** 400: в назначении действие, которого у разрешения нет. */
export const unknownActionError = (actions: string[]) =>
  new AppException(
    HttpStatus.BAD_REQUEST,
    'action_not_in_permission',
    'Actions do not belong to the permission',
    { actions },
  );
