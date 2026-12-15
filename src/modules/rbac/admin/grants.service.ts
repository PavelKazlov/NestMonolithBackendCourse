import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { randomUUID } from 'node:crypto';
import { Repository } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { isUniqueViolation } from '@/core/database/pg-errors';
import { GrantAction } from '@/modules/rbac/entities/grant-action.entity';
import {
  Grant,
  GRANTS_ROLE_PERMISSION_UNIQUE,
} from '@/modules/rbac/entities/grant.entity';
import { Permission } from '@/modules/rbac/entities/permission.entity';
import { Role } from '@/modules/rbac/entities/role.entity';
import { PolicyWriter } from '@/modules/rbac/policy/policy-writer';
import {
  grantExistsError,
  grantNotFoundError,
  permissionNotFoundError,
  roleNotFoundError,
  unknownActionError,
} from '@/modules/rbac/rbac.errors';
import { GrantResponse } from './dto/rbac-admin-responses.dto';
import { GrantBodyDto } from './dto/rbac-admin.dto';
import { auditPolicyChange } from './rbac-admin-audit';

/**
 * Назначение в виде, удобном для ответа: имена выбранных действий
 * собираются подзапросом прямо в строку.
 */
const GRANT_VIEW_SQL = `
  SELECT g.id,
         g.role_id       AS "roleId",
         g.permission_id AS "permissionId",
         g.all_actions   AS "allActions",
         ARRAY(SELECT pa.name
                 FROM grant_actions ga
                 JOIN permission_actions pa ON pa.id = ga.permission_action_id
                WHERE ga.grant_id = g.id
                ORDER BY pa.name)::text[] AS actions,
         g.created_at    AS "createdAt",
         g.updated_at    AS "updatedAt"
    FROM grants g`;

/**
 * Управление назначениями «роль → разрешение» (спека 1.1, раздел 1.3.4).
 */
@Injectable()
export class GrantsService {
  constructor(
    @InjectRepository(Grant) private readonly grants: Repository<Grant>,
    @InjectRepository(GrantAction)
    private readonly grantActions: Repository<GrantAction>,
    @InjectRepository(Role) private readonly roles: Repository<Role>,
    @InjectRepository(Permission)
    private readonly permissions: Repository<Permission>,
    private readonly writer: PolicyWriter,
    private readonly audit: AuditLogger,
  ) {}

  list(): Promise<GrantResponse[]> {
    return this.grants.query(`${GRANT_VIEW_SQL} ORDER BY g.created_at, g.id`);
  }

  async create(
    actorUserId: string,
    body: GrantBodyDto,
  ): Promise<GrantResponse> {
    const { result, version } = await this.writer.apply(async () => {
      const actionIds = await this.resolve(body);
      const id = randomUUID();
      await this.write(() =>
        this.grants.insert({
          id,
          roleId: body.roleId,
          permissionId: body.permissionId,
          allActions: actionIds.length === 0,
        }),
      );
      await this.insertActions(id, actionIds);
      return this.findOrFail(id);
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'grant',
      operation: 'create',
      entityId: result.id,
      policyVersion: version,
    });
    return result;
  }

  /**
   * Полная замена: роль, разрешение и набор действий. Прежний список
   * выбранных действий удаляется целиком и записывается заново — у строк
   * `grant_actions` нет собственного id, на них никто не ссылается.
   */
  async replace(
    actorUserId: string,
    grantId: string,
    body: GrantBodyDto,
  ): Promise<GrantResponse> {
    const { result, version } = await this.writer.apply(async () => {
      await this.findOrFail(grantId);
      const actionIds = await this.resolve(body);
      await this.write(() =>
        this.grants.update(
          { id: grantId },
          {
            roleId: body.roleId,
            permissionId: body.permissionId,
            allActions: actionIds.length === 0,
          },
        ),
      );
      await this.grantActions.delete({ grantId });
      await this.insertActions(grantId, actionIds);
      return this.findOrFail(grantId);
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'grant',
      operation: 'replace',
      entityId: grantId,
      policyVersion: version,
    });
    return result;
  }

  /**
   * Удаление назначения. Если это последнее назначение, через которое
   * кто-то держит `rbac@manage`, инвариант в `apply` вернёт 409.
   * Выбранные действия удалятся каскадом.
   */
  async delete(actorUserId: string, grantId: string): Promise<void> {
    const { version } = await this.writer.apply(async () => {
      await this.findOrFail(grantId);
      await this.grants.delete({ id: grantId });
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'grant',
      operation: 'delete',
      entityId: grantId,
      policyVersion: version,
    });
  }

  /**
   * Проверки спеки 1.3.4, шаг 2: роль и разрешение существуют (404),
   * перечисленные действия принадлежат разрешению (400).
   *
   * Возвращает id выбранных действий; пустой массив — «все действия».
   * Здесь же соблюдается правило, которое БД выразить не может (см.
   * grant-action.entity.ts): в назначение попадают только действия ЕГО
   * разрешения, потому что id ищутся среди действий именно этого разрешения.
   */
  private async resolve(body: GrantBodyDto): Promise<string[]> {
    if (!(await this.roles.existsBy({ id: body.roleId }))) {
      throw roleNotFoundError();
    }
    const permission = await this.permissions.findOne({
      where: { id: body.permissionId },
      relations: { actions: true },
    });
    if (!permission) throw permissionNotFoundError();

    const requested = body.actions ?? [];
    const byName = new Map(
      (permission.actions ?? []).map((action) => [action.name, action.id]),
    );
    const unknown = requested.filter((name) => !byName.has(name));
    if (unknown.length > 0) throw unknownActionError(unknown.sort());
    return requested.map((name) => byName.get(name)!);
  }

  private async insertActions(
    grantId: string,
    actionIds: string[],
  ): Promise<void> {
    if (actionIds.length === 0) return;
    await this.grantActions.insert(
      actionIds.map((permissionActionId) => ({ grantId, permissionActionId })),
    );
  }

  private async findOrFail(grantId: string): Promise<GrantResponse> {
    const rows: GrantResponse[] = await this.grants.query(
      `${GRANT_VIEW_SQL} WHERE g.id = $1`,
      [grantId],
    );
    if (rows.length === 0) throw grantNotFoundError();
    return rows[0];
  }

  /** Вторая пара «роль + разрешение» → 409 по уникальному индексу БД. */
  private async write(operation: () => Promise<unknown>): Promise<void> {
    try {
      await operation();
    } catch (error: unknown) {
      if (isUniqueViolation(error, GRANTS_ROLE_PERMISSION_UNIQUE)) {
        throw grantExistsError();
      }
      throw error;
    }
  }
}
