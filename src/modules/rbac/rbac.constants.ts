/**
 * Шаблон имени роли, разрешения и действия (спека 1.1, раздел 1.3.2):
 * от 1 до 64 символов, первая — латинская буква в нижнем регистре, дальше
 * буквы, цифры, `.`, `_`, `-`.
 *
 * Один шаблон используется в трёх местах, и все три берут его отсюда:
 * - DTO (class-validator) — 400 до обращения к БД;
 * - CHECK-ограничения в БД — последний рубеж, если кто-то пишет в таблицы
 *   в обход API;
 * - декоратор `@Authorize` — опечатка в коде обработчика падает при старте.
 */
export const RBAC_NAME_PATTERN = /^[a-z][a-z0-9._-]{0,63}$/;

/** Тот же шаблон как SQL-литерал для CHECK (`~` — регулярное выражение PostgreSQL). */
export const RBAC_NAME_SQL_CHECK = (column: string) =>
  `"${column}" ~ '^[a-z][a-z0-9._-]{0,63}$'`;

export const RBAC_NAME_MAX_LENGTH = 64;
export const RBAC_DESCRIPTION_MAX_LENGTH = 500;
/** `actions` разрешения: от 1 до 64 уникальных значений (раздел 1.3.3). */
export const RBAC_MAX_ACTIONS = 64;
/**
 * Верхняя граница `roleIds` в `PUT /admin/rbac/users/{id}/roles`. Спека числа
 * не задаёт; граница нужна, чтобы один запрос не мог прислать миллион id
 * (общее правило: любой входной массив ограничен).
 */
export const RBAC_MAX_USER_ROLES = 100;

/**
 * Разрешение и действие администратора RBAC. На них завязан инвариант
 * «в системе остаётся хотя бы один пользователь с `rbac@manage`».
 */
export const RBAC_PERMISSION = 'rbac';
export const RBAC_MANAGE_ACTION = 'manage';

/** Роли и разрешения начальной загрузки (спека 1.1, раздел 1.1). */
export const ROLE_USER = 'user';
export const ROLE_ADMIN = 'admin';
export const USERS_PERMISSION = 'users';
export const USERS_ACTIONS = [
  'read',
  'read_any',
  'update',
  'update_any',
  'delete',
  'delete_any',
  'list',
] as const;
/** Что роль `user` получает на `users`: свой профиль, его изменение и удаление. */
export const USER_ROLE_USERS_ACTIONS = ['read', 'update', 'delete'] as const;

/** Фиксированный id единственной строки `rbac_policy_state`. */
export const POLICY_STATE_ID = 1;
