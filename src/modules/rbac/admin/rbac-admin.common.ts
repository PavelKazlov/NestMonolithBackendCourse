import {
  applyDecorators,
  Controller,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  UseInterceptors,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiConflictResponse,
  ApiNotFoundResponse,
  ApiTags,
} from '@nestjs/swagger';

import { AppException } from '@/core/errors/app.exception';
import { ErrorResponse } from '@/modules/auth/registration/dto/registration-responses.dto';
import { Authorize } from '@/modules/rbac/authorization/authorize.decorator';
import {
  RBAC_MANAGE_ACTION,
  RBAC_PERMISSION,
} from '@/modules/rbac/rbac.constants';
import { RbacAdminAuditInterceptor } from './rbac-admin-audit.interceptor';

/**
 * Общая «шапка» административного контроллера RBAC:
 * - путь под `/admin/rbac`;
 * - `@Authorize('rbac', 'manage')` на ВЕСЬ контроллер: сначала сессия (401),
 *   потом право `rbac@manage` (403). Забыть защиту на новом методе нельзя:
 *   она висит на классе;
 * - аудит отклонённых операций;
 * - общие ответы для OpenAPI.
 */
export function RbacAdminController(path: string) {
  return applyDecorators(
    Controller(`admin/rbac/${path}`),
    ApiTags('rbac: admin'),
    Authorize(RBAC_PERMISSION, RBAC_MANAGE_ACTION),
    UseInterceptors(RbacAdminAuditInterceptor),
    ApiBadRequestResponse({
      type: ErrorResponse,
      description: 'validation_failed | action_not_in_permission',
    }),
    ApiNotFoundResponse({ type: ErrorResponse }),
    ApiConflictResponse({ type: ErrorResponse }),
  );
}

/**
 * `:id` из пути, проверенный как UUID. Невалидный id → 400 `validation_failed`
 * (спека 1.4: «невалидный идентификатор»), а не 500 от PostgreSQL
 * («invalid input syntax for type uuid»).
 */
export const IdParam = () =>
  Param(
    'id',
    new ParseUUIDPipe({
      exceptionFactory: () =>
        new AppException(
          HttpStatus.BAD_REQUEST,
          'validation_failed',
          'id must be a UUID',
        ),
    }),
  );
