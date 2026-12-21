import {
  CallHandler,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Injectable,
  NestInterceptor,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';
import { catchError, Observable, throwError } from 'rxjs';

import { AuditLogger } from '@/core/audit/audit-logger';
import { isDatabaseUnavailable } from '@/core/database/pg-errors';
import { AppException } from '@/core/errors/app.exception';
import '@/modules/auth/tokens/auth-request';

/**
 * Аудит ОТКЛОНЁННЫХ административных операций (спека 1.1, раздел 1.5:
 * «отклонённые административные операции с результатом 400, 403, 404, 409
 * или 503»).
 *
 * Кто что ловит:
 * - 401, 403 и 503 авторизации бросает глобальный AuthorizationGuard (1.3) —
 *   до interceptor'а дело не доходит, отказ пишет сам guard;
 * - 400 от ValidationPipe, 404/409 от сервисов, 503 от недоступной БД
 *   возникают внутри `next.handle()` — их и ловит этот interceptor.
 *
 * В запись идут только идентификаторы: кто, какая операция, id из пути,
 * статус и код ошибки. Тела запроса нет: там описание и имена, которые
 * администратор ещё не успел сохранить.
 */
@Injectable()
export class RbacAdminAuditInterceptor implements NestInterceptor {
  constructor(private readonly audit: AuditLogger) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const request = context.switchToHttp().getRequest<FastifyRequest>();
    const operation = `${context.getClass().name}.${context.getHandler().name}`;
    return next.handle().pipe(
      catchError((error: unknown) => {
        const params = request.params as Record<string, string> | undefined;
        this.audit.warn('rbac.admin.rejected', {
          actorUserId: request.auth?.userId,
          operation,
          entityId: params?.id,
          status: statusOf(error),
          code: error instanceof AppException ? error.code : undefined,
        });
        return throwError(() => error);
      }),
    );
  }
}

/** Тот же статус, который выберет AllExceptionsFilter. */
function statusOf(error: unknown): number {
  if (error instanceof HttpException) return error.getStatus();
  if (isDatabaseUnavailable(error)) return HttpStatus.SERVICE_UNAVAILABLE;
  return HttpStatus.INTERNAL_SERVER_ERROR;
}
