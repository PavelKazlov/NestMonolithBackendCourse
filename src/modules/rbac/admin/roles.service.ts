import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { randomUUID } from 'node:crypto';
import { Repository } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { isUniqueViolation } from '@/core/database/pg-errors';
import { Grant } from '@/modules/rbac/entities/grant.entity';
import { Role, ROLES_NAME_UNIQUE } from '@/modules/rbac/entities/role.entity';
import { UserRole } from '@/modules/rbac/entities/user-role.entity';
import { PolicyWriter } from '@/modules/rbac/policy/policy-writer';
import {
  roleInUseError,
  roleNameTakenError,
  roleNotFoundError,
} from '@/modules/rbac/rbac.errors';
import { RoleResponse } from './dto/rbac-admin-responses.dto';
import { RoleBodyDto } from './dto/rbac-admin.dto';
import { auditPolicyChange } from './rbac-admin-audit';

/**
 * Управление ролями (спека 1.1, раздел 1.3.2).
 *
 * Каждое изменение идёт через `PolicyWriter.apply`: версия + 1, запись,
 * проверка инварианта `rbac@manage` — одной транзакцией.
 */
@Injectable()
export class RolesService {
  constructor(
    @InjectRepository(Role) private readonly roles: Repository<Role>,
    @InjectRepository(Grant) private readonly grants: Repository<Grant>,
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
    private readonly writer: PolicyWriter,
    private readonly audit: AuditLogger,
  ) {}

  async list(): Promise<RoleResponse[]> {
    const roles = await this.roles.find({ order: { name: 'ASC' } });
    return roles.map(toRoleResponse);
  }

  async create(actorUserId: string, body: RoleBodyDto): Promise<RoleResponse> {
    const { result: role, version } = await this.writer.apply(async () => {
      const role = this.roles.create({
        id: randomUUID(),
        name: body.name,
        description: body.description ?? null,
      });
      await this.write(() => this.roles.insert(role));
      return role;
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'role',
      operation: 'create',
      entityId: role.id,
      policyVersion: version,
    });
    return toRoleResponse(role);
  }

  /**
   * PUT — полная замена изменяемых полей: не переданный `description`
   * становится `null`, а не «остаётся прежним» (это семантика PATCH).
   */
  async replace(
    actorUserId: string,
    roleId: string,
    body: RoleBodyDto,
  ): Promise<RoleResponse> {
    const { result: role, version } = await this.writer.apply(async () => {
      await this.findOrFail(roleId);
      await this.write(() =>
        this.roles.update(
          { id: roleId },
          { name: body.name, description: body.description ?? null },
        ),
      );
      return this.findOrFail(roleId);
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'role',
      operation: 'replace',
      entityId: roleId,
      policyVersion: version,
    });
    return toRoleResponse(role);
  }

  /**
   * Удалить можно только роль без назначений разрешений и без пользователей
   * (спека 1.3.2). Иначе 409: удаление незаметно меняло бы чьи-то права.
   * Проверяем сами, чтобы вернуть понятный код; внешние ключи с RESTRICT —
   * вторая линия защиты.
   */
  async delete(actorUserId: string, roleId: string): Promise<void> {
    const { version } = await this.writer.apply(async () => {
      await this.findOrFail(roleId);
      const inUse =
        (await this.grants.existsBy({ roleId })) ||
        (await this.userRoles.existsBy({ roleId }));
      if (inUse) throw roleInUseError();
      await this.roles.delete({ id: roleId });
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'role',
      operation: 'delete',
      entityId: roleId,
      policyVersion: version,
    });
  }

  private async findOrFail(roleId: string): Promise<Role> {
    const role = await this.roles.findOneBy({ id: roleId });
    if (!role) throw roleNotFoundError();
    return role;
  }

  /** Запись с переводом конфликта уникального имени в 409 (спека 1.3.2, шаг 4). */
  private async write(operation: () => Promise<unknown>): Promise<void> {
    try {
      await operation();
    } catch (error: unknown) {
      if (isUniqueViolation(error, ROLES_NAME_UNIQUE)) {
        throw roleNameTakenError();
      }
      throw error;
    }
  }
}

export function toRoleResponse(role: Role): RoleResponse {
  return {
    id: role.id,
    name: role.name,
    description: role.description,
    createdAt: role.createdAt,
    updatedAt: role.updatedAt,
  };
}
