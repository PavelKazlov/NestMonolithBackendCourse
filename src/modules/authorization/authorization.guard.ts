import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Logger,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';

import { AuditLogger } from '@/core/audit/audit-logger';
import { AppException } from '@/core/errors/app.exception';
import { CsrfPolicy } from '@/core/security/csrf.policy';
import '@/modules/auth/tokens/auth-request';
import {
  ACCESS_COOKIE,
  TokenKind,
} from '@/modules/auth/tokens/token.constants';
import {
  invalidSessionError,
  SessionService,
} from '@/modules/auth/session/session.service';
import {
  RbacDecision,
  RbacService,
} from '@/modules/rbac/authorization/rbac.service';
import {
  authorizationUnavailableError,
  permissionDeniedError,
  RbacUnavailableError,
} from '@/modules/rbac/rbac.errors';
import { PermissionRequirement, resolveRouteAccess } from './route-access';

/** Методы, которые не меняют состояние (RFC 9110). */
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Единая цепочка авторизации для ВСЕХ маршрутов (спека 1.3, разделы 1.3.1,
 * 1.6): access → актуальный пользователь → CSRF → RBAC → обработчик.
 *
 * Зарегистрирован глобально (`APP_GUARD` в AuthorizationModule), поэтому
 * срабатывает на каждом маршруте раньше guard'ов контроллера (rate limit),
 * pipes (валидация тела) и самого обработчика. Значит:
 * - запрос без права не доходит ни до валидации, ни до чтения ресурса, и
 *   по разнице «403 или 404» нельзя перебирать чужие id;
 * - новый маршрут не может «забыть» защиту: без декларации он получит 503.
 *
 * Почему ОДИН guard, а не три глобальных (Access, Csrf, Rbac). Порядок
 * нескольких APP_GUARD зависит от порядка регистрации модулей и провайдеров,
 * его не видно в коде и легко сломать перестановкой импорта. Здесь порядок
 * записан строками одного метода, и его проверяет e2e-тест «порядок»
 * (test/authorization.e2e-spec.ts).
 *
 * Коды ответов (спека 1.3.1, 1.4):
 * - 401 `invalid_session` — личность не установлена (нет/битый/истёкший
 *   access, пользователь не `active`). RBAC не вызывается;
 * - 403 `csrf_rejected` / `permission_denied` — личность есть, запрос запрещён;
 * - 503 `authorization_unavailable` — нельзя решить безопасно: упало чтение
 *   пользователя, версии или снимка RBAC, либо маршрут без корректной
 *   декларации. Временный сбой НЕ маскируется под 401 (клиент разлогинил бы
 *   пользователя) и не под 403 (выглядело бы как отзыв прав).
 */
@Injectable()
export class AuthorizationGuard implements CanActivate {
  private readonly logger = new Logger(AuthorizationGuard.name);

  constructor(
    private readonly sessions: SessionService,
    private readonly rbac: RbacService,
    private readonly csrf: CsrfPolicy,
    private readonly audit: AuditLogger,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<FastifyRequest>();
    const operation = `${context.getClass().name}.${context.getHandler().name}`;

    // Шаг 1: найти серверную декларацию операции.
    const result = resolveRouteAccess(context.getHandler(), context.getClass());
    if (!result.ok) {
      // Маршрут без корректной декларации НЕ открывается (fail closed).
      // Readiness уже снят при старте (RouteAccessInspector), а если запрос
      // всё же дошёл до процесса — 503, обработчик не запускается.
      this.audit.warn('authz.unavailable', {
        category: 'route_configuration',
        problem: result.problem,
        operation,
      });
      throw authorizationUnavailableError();
    }
    const access = result.access;

    // Публичная операция: access-cookie не разбираем вовсе (битая cookie
    // не мешает входу). CSRF остаётся: login/refresh/logout меняют состояние.
    if (access.kind === 'public') {
      this.csrf.assert(request);
      return true;
    }

    // Квитанция предъявлена: access и RBAC не запускаются, квитанцию
    // проверит обработчик. Cookie при этом не читается, даже если пришла.
    if (access.kind === 'receipt' && hasHeader(request, access.header)) {
      this.csrf.assert(request);
      return true;
    }

    // Квитанции нет, и пары для обычной цепочки не объявлено: ни сессии,
    // ни квитанции — личность не установлена.
    if (!access.requirement) {
      this.audit.warn('access.denied', { reason: 'missing', operation });
      throw invalidSessionError();
    }

    // Шаги 2–4: access JWT и актуальный пользователь (иначе 401 или 503).
    const userId = await this.authenticate(request, operation);
    request.auth = { userId };

    // Шаг 5: CSRF для изменения — уже ПОСЛЕ установленной личности.
    this.csrf.assert(request, userId);

    // Шаги 6–9: актуальный RBAC.
    await this.authorize(userId, access.requirement, operation, request);
    return true;
  }

  /**
   * Проверка access и пользователя делегируется `SessionService` (1.2):
   * подпись HS256, claims, `token_use=access`, пользователь `active`.
   * 401 с категорией в журнале (`access.denied`) он пишет сам.
   *
   * Всё, что не 401, — сбой зависимости (обычно недоступная БД
   * пользователей). Спека 1.3.6: «чтение пользователя не удалось → 503».
   */
  private async authenticate(
    request: FastifyRequest,
    operation: string,
  ): Promise<string> {
    try {
      return await this.sessions.authenticate(
        request.cookies?.[ACCESS_COOKIE],
        TokenKind.Access,
      );
    } catch (error: unknown) {
      if (error instanceof AppException) throw error;
      this.audit.warn('authz.unavailable', { category: 'users', operation });
      this.logger.error({ err: error }, 'User lookup failed');
      throw authorizationUnavailableError();
    }
  }

  /**
   * Решение RBAC с журналом (спека 1.3, раздел 1.5): `requestId` (pino
   * добавляет сам), `actorUserId`, операция, серверные `permission` и
   * `action`, версия политики и результат. Списков ролей в журнале нет.
   */
  private async authorize(
    actorUserId: string,
    { permission, action }: PermissionRequirement,
    operation: string,
    request: FastifyRequest,
  ): Promise<void> {
    let decision: RbacDecision;
    try {
      decision = await this.rbac.check(actorUserId, { permission, action });
    } catch (error: unknown) {
      if (!(error instanceof RbacUnavailableError)) throw error;
      // Старый снимок не используется — PolicyStore его уже выбросил.
      this.audit.warn('authz.unavailable', {
        category: error.category,
        operation,
        actorUserId,
      });
      throw authorizationUnavailableError();
    }

    const fields = {
      operation,
      actorUserId,
      permission,
      action,
      policyVersion: decision.version,
    };
    if (!decision.allowed) {
      this.audit.warn('authz.denied', {
        category: 'permission_denied',
        ...fields,
      });
      throw permissionDeniedError();
    }
    // «Успешный допуск к критическим операциям» (раздел 1.5). Критическими
    // считаем все изменяющие операции: правило не нужно помнить при
    // добавлении маршрута, а чтение не засоряет журнал.
    if (!SAFE_METHODS.has(request.method)) {
      this.audit.info('authz.allowed', fields);
    }
  }
}

/** Заголовок присутствует и не пустой. */
function hasHeader(request: FastifyRequest, header: string): boolean {
  const value = request.headers[header];
  return typeof value === 'string' && value.length > 0;
}
