import { applyDecorators, SetMetadata, UseGuards } from '@nestjs/common';
import {
  ApiCookieAuth,
  ApiForbiddenResponse,
  ApiServiceUnavailableResponse,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';

import { ErrorResponse } from '@/modules/auth/registration/dto/registration-responses.dto';
import { AccessGuard } from '@/modules/auth/session/access.guard';
import { RBAC_NAME_PATTERN } from '@/modules/rbac/rbac.constants';
import { RbacGuard } from './rbac.guard';
import { PERMISSION_REQUIREMENT, PermissionRequirement } from './rbac.service';

/**
 * `@Authorize('users', 'read')` — защищённая операция с требованием
 * `permission@action` (спека 1.1: «каждая защищённая операция задаёт
 * permission и action в серверной конфигурации обработчика»).
 *
 * Требование задаёт КОД, а не клиент: в запросе нет поля «какое право
 * проверить». Иначе клиент попросил бы проверить что-нибудь слабое.
 *
 * Декоратор собирает три вещи:
 * 1. метаданные с требованием (их прочитает RbacGuard);
 * 2. guard'ы в фиксированном порядке: сначала AccessGuard (кто это? иначе
 *    401), потом RbacGuard (можно ли ему? иначе 403). Nest выполняет guard'ы
 *    из `@UseGuards` слева направо, поэтому 401 всегда раньше 403
 *    (спека, «Типичные сбои»: неаутентифицированный запрос не должен
 *    получать 403);
 * 3. описание для OpenAPI: cookie-авторизация и ответы 401/403/503.
 *
 * Значения проверяются при ЗАГРУЗКЕ модуля: опечатка `'Users'` или
 * `'read any'` уронит приложение при старте, а не превратится в вечный 403.
 *
 * В задании 1.3 появится глобальная цепочка guard'ов и обязательная
 * декларация каждого маршрута; этот декоратор станет её частью.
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
    UseGuards(AccessGuard, RbacGuard),
    ApiCookieAuth('access_token'),
    ApiUnauthorizedResponse({
      type: ErrorResponse,
      description: 'invalid_session',
    }),
    ApiForbiddenResponse({
      type: ErrorResponse,
      description: `forbidden (нужно ${permission}@${action}) | csrf_rejected`,
    }),
    ApiServiceUnavailableResponse({
      type: ErrorResponse,
      description: 'rbac_unavailable | service_unavailable',
    }),
  );
}
