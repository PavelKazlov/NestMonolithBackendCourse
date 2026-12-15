import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { randomUUID } from 'node:crypto';
import { In, Repository } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { isUniqueViolation } from '@/core/database/pg-errors';
import { GrantAction } from '@/modules/rbac/entities/grant-action.entity';
import { Grant } from '@/modules/rbac/entities/grant.entity';
import { PermissionAction } from '@/modules/rbac/entities/permission-action.entity';
import {
  Permission,
  PERMISSIONS_NAME_UNIQUE,
} from '@/modules/rbac/entities/permission.entity';
import { PolicyWriter } from '@/modules/rbac/policy/policy-writer';
import {
  actionInUseError,
  permissionInUseError,
  permissionNameTakenError,
  permissionNotFoundError,
} from '@/modules/rbac/rbac.errors';
import { PermissionResponse } from './dto/rbac-admin-responses.dto';
import { PermissionBodyDto } from './dto/rbac-admin.dto';
import { auditPolicyChange } from './rbac-admin-audit';

/**
 * Управление разрешениями и их действиями (спека 1.1, раздел 1.3.3).
 */
@Injectable()
export class PermissionsService {
  constructor(
    @InjectRepository(Permission)
    private readonly permissions: Repository<Permission>,
    @InjectRepository(PermissionAction)
    private readonly actions: Repository<PermissionAction>,
    @InjectRepository(Grant) private readonly grants: Repository<Grant>,
    @InjectRepository(GrantAction)
    private readonly grantActions: Repository<GrantAction>,
    private readonly writer: PolicyWriter,
    private readonly audit: AuditLogger,
  ) {}

  async list(): Promise<PermissionResponse[]> {
    const permissions = await this.permissions.find({
      relations: { actions: true },
      order: { name: 'ASC' },
    });
    return permissions.map(toPermissionResponse);
  }

  async create(
    actorUserId: string,
    body: PermissionBodyDto,
  ): Promise<PermissionResponse> {
    const { result, version } = await this.writer.apply(async () => {
      const id = randomUUID();
      await this.write(() =>
        this.permissions.insert({
          id,
          name: body.name,
          description: body.description ?? null,
        }),
      );
      await this.insertActions(id, body.actions);
      return this.findOrFail(id);
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'permission',
      operation: 'create',
      entityId: result.id,
      policyVersion: version,
    });
    return toPermissionResponse(result);
  }

  /**
   * Полная замена имени, описания и набора действий.
   *
   * Набор действий меняется «разницей», а не «удалить всё и вставить заново»:
   * - действия, оставшиеся в наборе, сохраняют свой id, и назначения на них
   *   не ломаются;
   * - удаляемое действие, выбранное в КОНКРЕТНОМ назначении, — 409
   *   `action_in_use` (спека 1.3.3). Назначения «все действия» строк
   *   в `grant_actions` не имеют и удалению не мешают: после изменения они
   *   просто охватывают оставшиеся действия;
   * - добавленное действие автоматически входит в назначения «все действия»
   *   и не входит в ограниченные — это следует из модели, ничего делать
   *   не нужно.
   *
   * Переименование `rbac` или удаление у него `manage` проверит инвариант
   * в `PolicyWriter.apply`: если носителей `rbac@manage` не останется — 409.
   */
  async replace(
    actorUserId: string,
    permissionId: string,
    body: PermissionBodyDto,
  ): Promise<PermissionResponse> {
    const { result, version } = await this.writer.apply(async () => {
      const current = await this.findOrFail(permissionId);
      const wanted = new Set(body.actions);
      const removed = (current.actions ?? []).filter(
        (action) => !wanted.has(action.name),
      );
      const kept = new Set((current.actions ?? []).map((a) => a.name));

      if (removed.length > 0) {
        const used = await this.grantActions.find({
          where: { permissionActionId: In(removed.map((a) => a.id)) },
        });
        if (used.length > 0) {
          const usedIds = new Set(used.map((row) => row.permissionActionId));
          throw actionInUseError(
            removed
              .filter((action) => usedIds.has(action.id))
              .map((action) => action.name)
              .sort(),
          );
        }
        await this.actions.delete({ id: In(removed.map((a) => a.id)) });
      }
      await this.insertActions(
        permissionId,
        body.actions.filter((name) => !kept.has(name)),
      );
      await this.write(() =>
        this.permissions.update(
          { id: permissionId },
          { name: body.name, description: body.description ?? null },
        ),
      );
      return this.findOrFail(permissionId);
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'permission',
      operation: 'replace',
      entityId: permissionId,
      policyVersion: version,
    });
    return toPermissionResponse(result);
  }

  /**
   * Удалить можно только разрешение без назначений ролям (спека 1.3.3).
   * Его действия удалятся каскадом: это части разрешения, а не чьи-то права.
   */
  async delete(actorUserId: string, permissionId: string): Promise<void> {
    const { version } = await this.writer.apply(async () => {
      await this.findOrFail(permissionId);
      if (await this.grants.existsBy({ permissionId })) {
        throw permissionInUseError();
      }
      await this.permissions.delete({ id: permissionId });
    });
    auditPolicyChange(this.audit, {
      actorUserId,
      entityType: 'permission',
      operation: 'delete',
      entityId: permissionId,
      policyVersion: version,
    });
  }

  private async insertActions(
    permissionId: string,
    names: string[],
  ): Promise<void> {
    if (names.length === 0) return;
    await this.actions.insert(
      names.map((name) => ({ id: randomUUID(), permissionId, name })),
    );
  }

  private async findOrFail(permissionId: string): Promise<Permission> {
    const permission = await this.permissions.findOne({
      where: { id: permissionId },
      relations: { actions: true },
    });
    if (!permission) throw permissionNotFoundError();
    return permission;
  }

  private async write(operation: () => Promise<unknown>): Promise<void> {
    try {
      await operation();
    } catch (error: unknown) {
      if (isUniqueViolation(error, PERMISSIONS_NAME_UNIQUE)) {
        throw permissionNameTakenError();
      }
      throw error;
    }
  }
}

/** Действия отдаются отсортированными: ответ детерминирован и удобен в тестах. */
export function toPermissionResponse(
  permission: Permission,
): PermissionResponse {
  return {
    id: permission.id,
    name: permission.name,
    description: permission.description,
    actions: (permission.actions ?? []).map((action) => action.name).sort(),
    createdAt: permission.createdAt,
    updatedAt: permission.updatedAt,
  };
}
