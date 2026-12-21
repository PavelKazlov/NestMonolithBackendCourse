import { Module } from '@nestjs/common';

import { CsrfPolicy } from './csrf.policy';

/**
 * Сквозная HTTP-безопасность: проверка Origin/CSRF (спека 1.2).
 *
 * До 1.3 здесь был глобальный `CsrfGuard` (APP_GUARD), который срабатывал
 * раньше всех. С 1.3 CSRF — шаг единой цепочки `AuthorizationGuard`
 * (access → user → CSRF → RBAC), поэтому модуль только предоставляет
 * политику, а вызывает её guard авторизации.
 */
@Module({
  providers: [CsrfPolicy],
  exports: [CsrfPolicy],
})
export class SecurityModule {}
