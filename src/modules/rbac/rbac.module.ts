import {
  Logger,
  Module,
  OnApplicationBootstrap,
  OnModuleInit,
} from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { ReadinessRegistry } from '@/core/health/readiness.registry';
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
 * - `authorization/` — `RbacService`: решение `permission@action`;
 * - `policy/` — снимок политики в памяти, его загрузка и версия;
 * - `admin/` — административный API `/admin/rbac/*`;
 * - начальная загрузка и роль `user` при активации.
 *
 * Зависимости направлены в одну сторону: rbac → users (UsersService).
 * Users про RBAC не знает.
 *
 * Экспорт `RbacService`: его вызывает глобальный `AuthorizationGuard` (1.3),
 * а обработчики — для дополнительных действий `*_any` (1.4–1.7).
 * Экспорт `PolicyWriter` (1.5): блокировка пользователя проверяет инвариант
 * `rbac@manage` под той же блокировкой, что административные изменения.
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
    RbacBootstrap,
    RbacUserActivationHook,
    RolesService,
    PermissionsService,
    GrantsService,
    UserRolesService,
    RbacAdminAuditInterceptor,
  ],
  // 1.5: `PolicyWriter` нужен изменению профиля — общая блокировка политики
  // и инвариант «остался активный носитель rbac@manage» при блокировке
  // пользователя.
  exports: [RbacService, PolicyWriter],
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
