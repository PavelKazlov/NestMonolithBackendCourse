import { Injectable, Logger } from '@nestjs/common';
import { DataSource } from 'typeorm';

import { POLICY_STATE_ID } from '@/modules/rbac/rbac.constants';
import {
  forbiddenError,
  policyUnavailableError,
} from '@/modules/rbac/rbac.errors';
import { isAllowed } from '@/modules/rbac/policy/policy-snapshot';
import { PolicyStore } from '@/modules/rbac/policy/policy-store';

/** Ключ метаданных, под которым обработчик хранит своё требование (`@Authorize`). */
export const PERMISSION_REQUIREMENT = 'rbac:requirement';

/** Что обработчик требует от пользователя: `permission@action`. */
export interface PermissionRequirement {
  permission: string;
  action: string;
}

/**
 * Проверка доступа `authorize(userId, permission, action)` (спека 1.1, 1.3.1).
 *
 * На вход приходит только проверенный `userId` — его кладёт AccessGuard
 * после проверки access JWT. Ролей в JWT нет: они читаются из БД на каждом
 * запросе, поэтому снятие роли действует со следующего запроса, а не через
 * 15 минут, когда истечёт токен.
 */
@Injectable()
export class RbacService {
  private readonly logger = new Logger(RbacService.name);

  constructor(
    private readonly dataSource: DataSource,
    private readonly policy: PolicyStore,
  ) {}

  /**
   * Ничего не возвращает при успехе («allowed» — это отсутствие исключения).
   * Отказ → 403 `forbidden`; политика недоступна → 503 `rbac_unavailable`.
   */
  async authorize(
    userId: string,
    { permission, action }: PermissionRequirement,
  ): Promise<void> {
    const { version, roleIds } = await this.readVersionAndRoles(userId);
    const snapshot = await this.policy.snapshotFor(version);
    if (!isAllowed(snapshot, roleIds, permission, action)) {
      throw forbiddenError();
    }
  }

  /**
   * Шаги 2 и 4 спеки одним запросом: версия политики и роли пользователя.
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
   * Любая ошибка здесь (БД недоступна, нет строки версии) → 503: решить,
   * разрешён ли доступ, мы не можем, а разрешать «на всякий случай» нельзя.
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
      throw policyUnavailableError();
    }
  }
}
