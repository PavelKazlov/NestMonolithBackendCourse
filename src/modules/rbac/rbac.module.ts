import {
  Logger,
  Module,
  OnApplicationBootstrap,
  OnModuleInit,
} from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { ReadinessRegistry } from '@/core/health/readiness.registry';
import { AuthModule } from '@/modules/auth/auth.module';
import { UserActivationHooks } from '@/modules/users/user-activation.hook';
import { UsersModule } from '@/modules/users/users.module';
import { GrantsService } from './admin/grants.service';
import { PermissionsService } from './admin/permissions.service';
import { RbacAdminAuditInterceptor } from './admin/rbac-admin-audit.interceptor';
import {
  GrantsController,
  PermissionsController,
  RolesController,
  UserRolesController,
} from './admin/rbac-admin.controllers';
import { RolesService } from './admin/roles.service';
import { UserRolesService } from './admin/user-roles.service';
import { RbacGuard } from './authorization/rbac.guard';
import { RbacService } from './authorization/rbac.service';
import { GrantAction } from './entities/grant-action.entity';
import { Grant } from './entities/grant.entity';
import { PermissionAction } from './entities/permission-action.entity';
import { Permission } from './entities/permission.entity';
import { RbacPolicyState } from './entities/rbac-policy-state.entity';
import { Role } from './entities/role.entity';
import { UserRole } from './entities/user-role.entity';
import { PolicyStore } from './policy/policy-store';
import { PolicyWriter } from './policy/policy-writer';
import { RbacBootstrap } from './rbac-bootstrap';
import { RbacUserActivationHook } from './rbac-user-activation.hook';

/**
 * Модуль RBAC (задание 1.1):
 * - `authorization/` — `authorize()`, `RbacGuard`, декоратор `@Authorize`;
 * - `policy/` — снимок политики в памяти, его загрузка и версия;
 * - `admin/` — административный API `/admin/rbac/*`;
 * - начальная загрузка и роль `user` при активации.
 *
 * Зависимости направлены в одну сторону: rbac → auth (AccessGuard) и
 * rbac → users (UsersService). Ни auth, ни users про RBAC не знают.
 *
 * Экспорт `RbacService` и `RbacGuard`: модули с защищёнными операциями
 * (профиль 1.4, список пользователей 1.7) повесят `@Authorize(...)`, а guard
 * создаётся в контексте модуля-потребителя.
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([
      Role,
      Permission,
      PermissionAction,
      Grant,
      GrantAction,
      UserRole,
      RbacPolicyState,
    ]),
    AuthModule,
    UsersModule,
  ],
  controllers: [
    RolesController,
    PermissionsController,
    GrantsController,
    UserRolesController,
  ],
  providers: [
    PolicyStore,
    PolicyWriter,
    RbacService,
    RbacGuard,
    RbacBootstrap,
    RbacUserActivationHook,
    RolesService,
    PermissionsService,
    GrantsService,
    UserRolesService,
    RbacAdminAuditInterceptor,
  ],
  exports: [RbacService, RbacGuard, AuthModule],
})
export class RbacModule implements OnModuleInit, OnApplicationBootstrap {
  private readonly logger = new Logger(RbacModule.name);

  constructor(
    private readonly activationHooks: UserActivationHooks,
    private readonly activationHook: RbacUserActivationHook,
    private readonly readiness: ReadinessRegistry,
    private readonly bootstrap: RbacBootstrap,
    private readonly policy: PolicyStore,
  ) {}

  onModuleInit(): void {
    this.activationHooks.register(this.activationHook);
    // Спека 1.3.6, шаг 1: «до успешной загрузки readiness-проверка не
    // проходит». Проверка заодно подтягивает новую версию, если она есть.
    this.readiness.register('rbac', () => this.policy.ensureCurrent());
  }

  /**
   * Старт: начальная загрузка (если конфигурация пуста), затем первая
   * загрузка снимка (спека, сценарий 3).
   *
   * Ошибки не роняют процесс. Без снимка защищённые операции получают 503,
   * readiness показывает `rbac: down`, а первый же запрос после восстановления
   * БД загрузит снимок сам. Упавший процесс было бы сложнее диагностировать,
   * и он не обслуживал бы даже публичные маршруты (регистрацию, вход).
   */
  async onApplicationBootstrap(): Promise<void> {
    try {
      await this.bootstrap.run();
    } catch (error: unknown) {
      this.logger.error({ err: error }, 'RBAC bootstrap failed');
    }
    try {
      await this.policy.reload();
    } catch {
      // Уже записано в аудит и лог внутри PolicyStore.
    }
  }
}
