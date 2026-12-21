import { Injectable, Logger } from '@nestjs/common';
import { DataSource } from 'typeorm';

import { PermissionRequirement } from '@/modules/authorization/route-access';
import { POLICY_STATE_ID } from '@/modules/rbac/rbac.constants';
import {
  authorizationUnavailableError,
  permissionDeniedError,
  RbacUnavailableError,
} from '@/modules/rbac/rbac.errors';
import {
  isAllowed,
  PolicySnapshot,
} from '@/modules/rbac/policy/policy-snapshot';
import { PolicyStore } from '@/modules/rbac/policy/policy-store';

/** Решение RBAC и версия политики, по которой оно принято (для журнала). */
export interface RbacDecision {
  allowed: boolean;
  version: number;
}

/**
 * Проверка доступа `permission@action` для пользователя (спека 1.1, 1.3.1).
 *
 * На вход приходит только проверенный `userId` — его кладёт глобальный
 * `AuthorizationGuard` после проверки access JWT и статуса пользователя.
 * Ролей в JWT нет: они читаются из БД на каждом запросе, поэтому снятие роли
 * действует со следующего запроса, а не через 15 минут, когда истечёт токен.
 */
@Injectable()
export class RbacService {
  private readonly logger = new Logger(RbacService.name);

  constructor(
    private readonly dataSource: DataSource,
    private readonly policy: PolicyStore,
  ) {}

  /**
   * Решение без HTTP-исключений: `{ allowed, version }`. Им пользуется
   * guard — ему нужна версия политики для журнала (спека 1.3, раздел 1.5).
   *
   * Неизвестное разрешение или действие — просто «нет совпадения», то есть
   * `allowed: false` (спека 1.3.2: «не являются ошибкой клиента»).
   *
   * Политика недоступна → `RbacUnavailableError` с категорией
   * `rbac_version` (не прочитали версию и роли) или `rbac_snapshot`
   * (не загрузили снимок).
   */
  async check(
    userId: string,
    { permission, action }: PermissionRequirement,
  ): Promise<RbacDecision> {
    const { version, roleIds } = await this.readVersionAndRoles(userId);
    let snapshot: PolicySnapshot;
    try {
      snapshot = await this.policy.snapshotFor(version);
    } catch {
      throw new RbacUnavailableError('rbac_snapshot');
    }
    return {
      allowed: isAllowed(snapshot, roleIds, permission, action),
      version: snapshot.version,
    };
  }

  /**
   * То же решение для кода обработчика: ничего не возвращает при успехе,
   * при отказе бросает 403 `permission_denied`, при сбое — 503.
   *
   * Пригодится для дополнительных действий `*_any` (спека 1.3, «Целевой
   * ресурс»): профиль объявляет `users@read`, а `users@read_any` обработчик
   * проверяет сам, если запрошен чужой id, — до поиска цели.
   */
  async authorize(
    userId: string,
    requirement: PermissionRequirement,
  ): Promise<void> {
    let decision: RbacDecision;
    try {
      decision = await this.check(userId, requirement);
    } catch {
      throw authorizationUnavailableError();
    }
    if (!decision.allowed) throw permissionDeniedError();
  }

  /**
   * Версия политики и роли пользователя одним запросом.
   *
   * Один SQL-оператор видит один согласованный срез данных. Если бы версию
   * и роли читали двумя запросами, между ними могло бы закоммититься
   * изменение политики, и мы сравнили бы роли «после» со снимком «до».
   *
   * `ARRAY(SELECT ...)` собирает роли в массив прямо в строке результата.
   * `::text[]` — чтобы драйвер `pg` гарантированно разобрал его в массив
   * строк JS (у `text[]` разборщик встроен).
   * Поиск идёт по первичному ключу `user_roles (user_id, role_id)`.
   *
   * Любая ошибка здесь (БД недоступна, нет строки версии) → недоступно:
   * решить, разрешён ли доступ, мы не можем, а разрешать «на всякий случай»
   * нельзя.
   */
  private async readVersionAndRoles(
    userId: string,
  ): Promise<{ version: number; roleIds: string[] }> {
    try {
      const rows: { version: string; roleIds: string[] }[] =
        await this.dataSource.query(
          `SELECT s.version,
                  ARRAY(SELECT ur.role_id FROM user_roles ur
                         WHERE ur.user_id = $1)::text[] AS "roleIds"
             FROM rbac_policy_state s
            WHERE s.id = $2`,
          [userId, POLICY_STATE_ID],
        );
      if (rows.length === 0) throw new Error('rbac_policy_state is empty');
      return { version: Number(rows[0].version), roleIds: rows[0].roleIds };
    } catch (error: unknown) {
      this.logger.error({ err: error }, 'RBAC policy version read failed');
      throw new RbacUnavailableError('rbac_version');
    }
  }
}
