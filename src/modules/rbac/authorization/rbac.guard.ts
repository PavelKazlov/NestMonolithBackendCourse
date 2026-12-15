import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Logger,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { FastifyRequest } from 'fastify';

import { AuditLogger } from '@/core/audit/audit-logger';
import { AppException } from '@/core/errors/app.exception';
import '@/modules/auth/tokens/auth-request';
import { forbiddenError } from '@/modules/rbac/rbac.errors';
import {
  PERMISSION_REQUIREMENT,
  PermissionRequirement,
  RbacService,
} from './rbac.service';

/**
 * Guard RBAC: вызывает `authorize()` до обработчика.
 *
 * Guard, а не проверка внутри обработчика, потому что он срабатывает ДО
 * pipes и самого обработчика. Значит, при отказе не выполняется ни валидация
 * тела, ни чтение целевого ресурса. Пользователь без права получает 403
 * одинаково для существующего и несуществующего id и не может перебирать
 * id по разнице «403 или 404» (спека 1.4).
 *
 * Отказ пишется в аудит здесь же. Interceptor'ы выполняются ПОСЛЕ guard'ов,
 * поэтому исключение guard'а они не увидят.
 */
@Injectable()
export class RbacGuard implements CanActivate {
  private readonly logger = new Logger(RbacGuard.name);

  constructor(
    private readonly reflector: Reflector,
    private readonly rbac: RbacService,
    private readonly audit: AuditLogger,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    // Требование метода важнее требования контроллера (getAllAndOverride).
    const requirement = this.reflector.getAllAndOverride<
      PermissionRequirement | undefined
    >(PERMISSION_REQUIREMENT, [context.getHandler(), context.getClass()]);
    const operation = `${context.getClass().name}.${context.getHandler().name}`;

    // Guard без требования — ошибка конфигурации. Запрет по умолчанию:
    // отсутствие правила НЕ означает «разрешено» (спека 1.6).
    if (!requirement) {
      this.logger.error({ operation }, 'RbacGuard without @Authorize');
      throw forbiddenError();
    }

    const request = context.switchToHttp().getRequest<FastifyRequest>();
    // AccessGuard стоит раньше и либо положил userId, либо уже ответил 401.
    // Если userId нет, guard'ы подключены не через @Authorize — это баг.
    if (!request.auth) {
      throw new Error('RbacGuard requires AccessGuard to run first');
    }
    const actorUserId = request.auth.userId;

    try {
      await this.rbac.authorize(actorUserId, requirement);
      return true;
    } catch (error: unknown) {
      if (error instanceof AppException) {
        // Отказ проверки доступа (спека 1.5): кто, какое право, какая операция.
        this.audit.warn(
          error.getStatus() === 403
            ? 'rbac.access.denied'
            : 'rbac.access.unavailable',
          {
            actorUserId,
            permission: requirement.permission,
            action: requirement.action,
            operation,
          },
        );
      }
      throw error;
    }
  }
}
