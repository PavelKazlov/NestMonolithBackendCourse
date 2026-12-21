import { Module } from '@nestjs/common';
import { APP_GUARD, DiscoveryModule } from '@nestjs/core';

import { SecurityModule } from '@/core/security/security.module';
import { AuthModule } from '@/modules/auth/auth.module';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { AuthorizationGuard } from './authorization.guard';
import { OwnershipChecker } from './ownership.checker';
import { RouteAccessInspector } from './route-access.inspector';

/**
 * Авторизация запросов (задание 1.3).
 *
 * Связывает три готовые части в одну цепочку:
 * - аутентификацию (1.2): `SessionService` — access JWT и статус пользователя;
 * - Origin/CSRF (1.2): `CsrfPolicy`;
 * - RBAC (1.1): `RbacService` — актуальный снимок политики.
 *
 * `APP_GUARD` делает `AuthorizationGuard` глобальным: он стоит перед КАЖДЫМ
 * маршрутом приложения. `DiscoveryModule` нужен инспектору, чтобы при старте
 * обойти все контроллеры и проверить их декларации.
 *
 * Сам модуль таблиц не добавляет и схему не меняет (спека 1.3, «Модель»).
 */
@Module({
  imports: [DiscoveryModule, SecurityModule, AuthModule, RbacModule],
  providers: [
    { provide: APP_GUARD, useClass: AuthorizationGuard },
    RouteAccessInspector,
    OwnershipChecker,
  ],
  exports: [OwnershipChecker],
})
export class AuthorizationModule {}
