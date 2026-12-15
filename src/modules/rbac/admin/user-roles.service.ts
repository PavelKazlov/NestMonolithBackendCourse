import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { Role } from '@/modules/rbac/entities/role.entity';
import { UserRole } from '@/modules/rbac/entities/user-role.entity';
import { PolicyWriter } from '@/modules/rbac/policy/policy-writer';
import {
  roleNotFoundError,
  userNotFoundError,
} from '@/modules/rbac/rbac.errors';
import { UsersService } from '@/modules/users/users.service';
import { UserRolesResponse } from './dto/rbac-admin-responses.dto';
import { auditPolicyChange } from './rbac-admin-audit';

/**
 * Роли пользователя (спека 1.1, раздел 1.3.5). Пользователь — чужая
 * сущность (модуль users), поэтому его существование проверяем через
 * `UsersService`, а не запросом к таблице `users`.
 */
@Injectable()
export class UserRolesService {
  constructor(
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
    @InjectRepository(Role) private readonly roles: Repository<Role>,
    private readonly users: UsersService,
    private readonly writer: PolicyWriter,
    private readonly audit: AuditLogger,
  ) {}

  async get(userId: string): Promise<UserRolesResponse> {
    if (!(await this.users.findAuthState(userId))) throw userNotFoundError();
    return { userId, roleIds: await this.roleIdsOf(userId) };
  }

  /**
   * Полная замена списка ролей. Пустой массив снимает все роли: дальше
   * у пользователя запрещены все защищённые операции (спека, сценарий 6).
   *
   * Если после замены не останется ни одного носителя `rbac@manage`
   * (например, администратор снял `admin` сам с себя, а других нет),
   * транзакция откатится с 409.
   */
  async replace(
    actorUserId: string,
    userId: string,
    roleIds: string[],
  ): Promise<UserRolesResponse> {
    const { result, version } = await this.writer.apply(async () => {
      if (!(await this.users.lockExisting(userId))) throw userNotFoundError();
      if (roleIds.length > 0) {
        const found = await this.roles.countBy({ id: In(roleIds) });
        if (found !== roleIds.length) throw roleNotFoundError();
      }
      await this.userRoles.delete({ userId });
      if (roleIds.length > 0) {
        await this.userRoles.insert(
          roleIds.map((roleId) => ({ userId, roleId })),
        );
      }
      return this.roleIdsOf(userId);
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'user_roles',
      operation: 'replace',
      entityId: userId,
      policyVersion: version,
    });
    return { userId, roleIds: result };
  }

  private async roleIdsOf(userId: string): Promise<string[]> {
    const rows = await this.userRoles.find({
      select: { roleId: true },
      where: { userId },
      order: { roleId: 'ASC' },
    });
    return rows.map((row) => row.roleId);
  }
}
