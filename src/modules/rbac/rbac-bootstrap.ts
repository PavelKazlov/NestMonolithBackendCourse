import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { randomUUID } from 'node:crypto';
import { Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { AuditLogger } from '@/core/audit/audit-logger';
import { ConfigService } from '@/core/config/config.service';
import { UserStatus } from '@/modules/users/user.entity';
import { UsersService } from '@/modules/users/users.service';
import { GrantAction } from './entities/grant-action.entity';
import { Grant } from './entities/grant.entity';
import { PermissionAction } from './entities/permission-action.entity';
import { Permission } from './entities/permission.entity';
import { RbacPolicyState } from './entities/rbac-policy-state.entity';
import { Role } from './entities/role.entity';
import { UserRole } from './entities/user-role.entity';
import { PolicyWriter } from './policy/policy-writer';
import {
  POLICY_STATE_ID,
  RBAC_MANAGE_ACTION,
  RBAC_PERMISSION,
  ROLE_ADMIN,
  ROLE_USER,
  USER_ROLE_USERS_ACTIONS,
  USERS_ACTIONS,
  USERS_PERMISSION,
} from './rbac.constants';

export type BootstrapOutcome =
  | { kind: 'seeded'; version: number; defaultRoleAssigned: number }
  | { kind: 'not_empty' }
  | { kind: 'admin_not_configured' }
  | { kind: 'admin_not_found' };

/**
 * Начальная загрузка RBAC (спека 1.1, раздел 1.1).
 *
 * Выполняется при старте приложения, но реально что-то делает ОДИН раз:
 * только если конфигурация пуста (нет ни ролей, ни разрешений). Повторный
 * старт видит непустую конфигурацию и ничего не переназначает. Публичной
 * операции у загрузки нет: только env и старт процесса.
 *
 * Что создаётся:
 * - разрешение `rbac` с действием `manage`;
 * - разрешение `users` с действиями read, read_any, update, update_any,
 *   delete, delete_any, list;
 * - роль `user`: `users@read`, `users@update`, `users@delete`;
 * - роль `admin`: `rbac@manage` и ВСЕ действия `users` (назначение
 *   `all_actions`: новые действия `users` admin получит автоматически);
 * - пользователь из `RBAC_BOOTSTRAP_ADMIN_USER_ID` получает `admin`;
 * - каждый `active` пользователь без ролей получает `user`.
 *
 * Без администратора загрузка не выполняется вовсе. Роли и разрешения без
 * единого носителя `rbac@manage` нарушили бы инвариант спеки, и исправить
 * это через API было бы невозможно: API сам требует `rbac@manage`.
 * Конфигурация остаётся пустой (все защищённые операции → 403), в лог
 * пишется ошибка, следующий старт с правильным env повторит попытку.
 */
@Injectable()
export class RbacBootstrap {
  constructor(
    @InjectRepository(RbacPolicyState)
    private readonly state: Repository<RbacPolicyState>,
    @InjectRepository(Role) private readonly roles: Repository<Role>,
    @InjectRepository(Permission)
    private readonly permissions: Repository<Permission>,
    @InjectRepository(PermissionAction)
    private readonly actions: Repository<PermissionAction>,
    @InjectRepository(Grant) private readonly grants: Repository<Grant>,
    @InjectRepository(GrantAction)
    private readonly grantActions: Repository<GrantAction>,
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
    private readonly users: UsersService,
    private readonly writer: PolicyWriter,
    private readonly config: ConfigService,
    private readonly audit: AuditLogger,
  ) {}

  async run(
    adminUserId = this.config.get('RBAC_BOOTSTRAP_ADMIN_USER_ID'),
  ): Promise<BootstrapOutcome> {
    const outcome = await this.seed(adminUserId);
    switch (outcome.kind) {
      case 'seeded':
        this.audit.info('rbac.bootstrap.completed', {
          adminUserId,
          policyVersion: outcome.version,
          defaultRoleAssigned: outcome.defaultRoleAssigned,
        });
        break;
      case 'admin_not_configured':
      case 'admin_not_found':
        this.audit.warn('rbac.bootstrap.skipped', {
          reason: outcome.kind,
          adminUserId,
        });
        break;
      case 'not_empty':
        break; // обычный старт: загрузка уже была
    }
    return outcome;
  }

  @Transactional()
  private async seed(adminUserId?: string): Promise<BootstrapOutcome> {
    // Блокируем строку версии ДО проверки «пусто ли». Два экземпляра
    // приложения, стартующие одновременно, иначе оба увидели бы пустую
    // конфигурацию и оба начали бы вставку (второй упал бы на уникальных
    // именах). С блокировкой второй дождётся первого и увидит «не пусто».
    await this.state.query(
      'SELECT version FROM rbac_policy_state WHERE id = $1 FOR UPDATE',
      [POLICY_STATE_ID],
    );
    if ((await this.roles.exists()) || (await this.permissions.exists())) {
      return { kind: 'not_empty' };
    }
    if (!adminUserId) return { kind: 'admin_not_configured' };
    if (!(await this.users.lockExisting(adminUserId))) {
      return { kind: 'admin_not_found' };
    }

    const rbac = await this.createPermission(RBAC_PERMISSION, [
      RBAC_MANAGE_ACTION,
    ]);
    const users = await this.createPermission(USERS_PERMISSION, USERS_ACTIONS);
    const userRole = await this.createRole(ROLE_USER, 'Обычный пользователь');
    const adminRole = await this.createRole(ROLE_ADMIN, 'Администратор');

    await this.createGrant(
      userRole,
      users.id,
      USER_ROLE_USERS_ACTIONS.map((name) => users.actionIds.get(name)!),
    );
    await this.createGrant(adminRole, rbac.id, [
      rbac.actionIds.get(RBAC_MANAGE_ACTION)!,
    ]);
    await this.createGrant(adminRole, users.id, []); // все действия

    // Сначала admin, потом `user` всем, у кого ролей нет. Администратор
    // уже с ролью и `user` не получит: его права и так шире.
    await this.userRoles.insert({ userId: adminUserId, roleId: adminRole });

    // Одна команда INSERT ... SELECT вместо цикла по пользователям: данные
    // не ходят в приложение и обратно, и сколько бы ни было пользователей,
    // это один запрос. Читает таблицу `users` напрямую — осознанное
    // исключение из правила «users только через UsersService»: это разовая
    // операция над множеством строк, похожая на миграцию данных.
    const assigned: { count: string }[] = await this.userRoles.query(
      `WITH inserted AS (
         INSERT INTO user_roles (user_id, role_id)
         SELECT u.id, $1 FROM users u
          WHERE u.status = $2
            AND NOT EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = u.id)
         RETURNING 1)
       SELECT count(*) AS count FROM inserted`,
      [userRole, UserStatus.Active],
    );

    const version = await this.writer.bumpVersion();
    await this.writer.assertManagerRemains();
    return {
      kind: 'seeded',
      version,
      defaultRoleAssigned: Number(assigned[0].count),
    };
  }

  private async createPermission(
    name: string,
    actionNames: readonly string[],
  ): Promise<{ id: string; actionIds: Map<string, string> }> {
    const id = randomUUID();
    await this.permissions.insert({ id, name, description: null });
    const rows = actionNames.map((action) => ({
      id: randomUUID(),
      permissionId: id,
      name: action,
    }));
    await this.actions.insert(rows);
    return { id, actionIds: new Map(rows.map((row) => [row.name, row.id])) };
  }

  private async createRole(name: string, description: string): Promise<string> {
    const id = randomUUID();
    await this.roles.insert({ id, name, description });
    return id;
  }

  private async createGrant(
    roleId: string,
    permissionId: string,
    actionIds: string[],
  ): Promise<void> {
    const id = randomUUID();
    await this.grants.insert({
      id,
      roleId,
      permissionId,
      allActions: actionIds.length === 0,
    });
    if (actionIds.length > 0) {
      await this.grantActions.insert(
        actionIds.map((permissionActionId) => ({
          grantId: id,
          permissionActionId,
        })),
      );
    }
  }
}
