import { applyDecorators, SetMetadata } from '@nestjs/common';
import {
  ApiCookieAuth,
  ApiForbiddenResponse,
  ApiServiceUnavailableResponse,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';

import { ErrorResponse } from '@/modules/auth/registration/dto/registration-responses.dto';
import { RBAC_NAME_PATTERN } from '@/modules/rbac/rbac.constants';

/**
 * Декларация доступа HTTP-операции (спека 1.3, раздел 1.3.2).
 *
 * Каждая операция ЗАРАНЕЕ относится к одному из трёх видов, и вид задаёт
 * серверный код, а не клиент:
 *
 * | Вид        | Декоратор                    | Что запускает глобальный guard   |
 * | ---------- | ---------------------------- | -------------------------------- |
 * | публичная  | `@Public()`                  | только CSRF для изменения        |
 * | защищённая | `@Authorize('users','read')` | access → user → CSRF → RBAC      |
 * | квитанция  | `@Receipt('Deletion-Receipt')` | заголовок есть → обработчик сам проверяет квитанцию; нет → пара, если объявлена |
 *
 * Сами декораторы ничего не проверяют: они только кладут метаданные на
 * метод или класс (через `reflect-metadata`). Решение принимает один
 * глобальный `AuthorizationGuard`, а при старте `RouteAccessInspector`
 * проходит по всем маршрутам и ищет ошибки конфигурации.
 *
 * Главное правило: отсутствие декларации — это ОШИБКА, а не «открыто».
 * До 1.3 маршрут без `@Authorize` был публичным, и новый эндпоинт, где
 * разработчик забыл декоратор, сразу оказывался доступен всем. Теперь такой
 * маршрут снимает readiness и отвечает 503 (fail closed).
 */

/** Ключи метаданных. Строки с префиксом, чтобы не пересечься с чужими. */
export const PUBLIC_ROUTE = 'authz:public';
export const PERMISSION_REQUIREMENT = 'authz:requirement';
export const RECEIPT_HEADER = 'authz:receipt';

/** Что обработчик требует от пользователя: `permission@action`. */
export interface PermissionRequirement {
  permission: string;
  action: string;
}

/**
 * `@Public()` — операция без сессии: регистрация, вход, refresh, logout,
 * health. Access-cookie такая операция не разбирает вовсе, поэтому старая
 * или битая cookie не мешает повторному входу (спека, сценарий 7).
 *
 * В OpenAPI ничего не добавляет: cookie security отмечается только у
 * защищённых операций.
 */
export const Public = () => SetMetadata(PUBLIC_ROUTE, true);

/**
 * `@Authorize('users', 'read')` — защищённая операция с требованием
 * `permission@action` (спека 1.3.1).
 *
 * Требование задаёт КОД, а не клиент: в запросе нет поля «какое право
 * проверить», иначе клиент попросил бы проверить что-нибудь слабое.
 *
 * Имена проверяются при ЗАГРУЗКЕ модуля: опечатка `'Users'` или `'read any'`
 * уронит приложение сразу, а не превратится в вечный 403.
 *
 * С 1.3 декоратор не подключает guard'ы (`UseGuards`): цепочку запускает
 * глобальный `AuthorizationGuard` для каждого маршрута. Здесь только
 * метаданные и описание для OpenAPI.
 */
export function Authorize(permission: string, action: string) {
  for (const value of [permission, action]) {
    if (!RBAC_NAME_PATTERN.test(value)) {
      throw new Error(`@Authorize: "${value}" is not a normalized RBAC name`);
    }
  }
  const requirement: PermissionRequirement = { permission, action };
  return applyDecorators(
    SetMetadata(PERMISSION_REQUIREMENT, requirement),
    ApiCookieAuth('access_token'),
    ApiUnauthorizedResponse({
      type: ErrorResponse,
      description: 'invalid_session',
    }),
    ApiForbiddenResponse({
      type: ErrorResponse,
      description: 'permission_denied | ownership_denied | csrf_rejected',
    }),
    ApiServiceUnavailableResponse({
      type: ErrorResponse,
      description: 'authorization_unavailable',
    }),
  );
}

/**
 * `@Receipt('Deletion-Receipt')` — доступ по квитанции (спека 1.3.2, 1.6).
 *
 * Если заголовок есть, access и RBAC НЕ запускаются: квитанция — это
 * секрет, который проверяет сам обработчик (например, статус удаления после
 * того, как сессия пользователя уже погашена). Рядом допустима одна пара
 * `@Authorize(...)` для вызова без заголовка — тогда обычная цепочка.
 *
 * Имя заголовка храним в нижнем регистре: Node отдаёт `request.headers`
 * именно так.
 */
export const Receipt = (header: string) =>
  SetMetadata(RECEIPT_HEADER, header.toLowerCase());

/** Итоговая декларация операции после разбора метаданных. */
export type RouteAccess =
  | { kind: 'public' }
  | { kind: 'protected'; requirement: PermissionRequirement }
  | {
      kind: 'receipt';
      header: string;
      requirement?: PermissionRequirement;
    };

/** Почему декларация некорректна. Пишется в журнал при старте и в 503. */
export type RouteAccessProblem =
  | 'missing'
  | 'public_with_requirement'
  | 'conflicting_requirements'
  | 'conflicting_receipts';

export type RouteAccessResult =
  | { ok: true; access: RouteAccess }
  | { ok: false; problem: RouteAccessProblem };

/**
 * Разбор декларации операции: одна чистая функция для двух мест —
 * проверки при старте и guard'а на каждом запросе. Значит, старт и рантайм
 * не могут разойтись во мнении, корректен ли маршрут.
 *
 * Метаданные читаются и с метода, и с класса: так `@Public()` или
 * `@Authorize()` можно повесить на весь контроллер. Но «метод переопределяет
 * класс» мы НЕ допускаем для разных значений: спека требует ровно одну пару,
 * а молчаливое переопределение легко не заметить на ревью.
 */
export function resolveRouteAccess(
  // eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
  handler: Function,
  // eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
  controller: Function,
): RouteAccessResult {
  const read = <T>(key: string): T[] =>
    [handler, controller]
      .map((target) => Reflect.getMetadata(key, target) as T | undefined)
      .filter((value): value is T => value !== undefined);

  const isPublic = read<boolean>(PUBLIC_ROUTE).includes(true);
  const requirements = unique(
    read<PermissionRequirement>(PERMISSION_REQUIREMENT),
    (r) => `${r.permission}@${r.action}`,
  );
  const receipts = unique(read<string>(RECEIPT_HEADER), (h) => h);

  if (requirements.length > 1) {
    return { ok: false, problem: 'conflicting_requirements' };
  }
  if (receipts.length > 1) {
    return { ok: false, problem: 'conflicting_receipts' };
  }
  const [requirement] = requirements;
  const [header] = receipts;

  if (isPublic) {
    // public вместе с парой или квитанцией: непонятно, что имел в виду
    // автор. Угадывать в сторону «открыто» нельзя.
    return requirement || header
      ? { ok: false, problem: 'public_with_requirement' }
      : { ok: true, access: { kind: 'public' } };
  }
  if (header) {
    return { ok: true, access: { kind: 'receipt', header, requirement } };
  }
  if (requirement) {
    return { ok: true, access: { kind: 'protected', requirement } };
  }
  return { ok: false, problem: 'missing' };
}

/** Одинаковые значения с класса и метода — не конфликт. */
function unique<T>(values: T[], key: (value: T) => string): T[] {
  return [...new Map(values.map((value) => [key(value), value])).values()];
}
