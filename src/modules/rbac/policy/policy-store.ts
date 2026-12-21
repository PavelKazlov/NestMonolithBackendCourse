import { Injectable, Logger } from '@nestjs/common';
import { DataSource, EntityManager } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { POLICY_STATE_ID } from '@/modules/rbac/rbac.constants';
import { authorizationUnavailableError } from '@/modules/rbac/rbac.errors';
import {
  buildPolicySnapshot,
  PolicyRows,
  PolicySnapshot,
} from './policy-snapshot';

/**
 * Хранилище снимка политики в памяти процесса (спека 1.1, раздел 1.3.6).
 *
 * Состояния (диаграмма из спеки):
 *
 *   Loading ──успех──▶ Ready ──version изменилась──▶ Reloading ──успех──▶ Ready
 *      │                                                │
 *      └──ошибка──▶ Unavailable ◀────────ошибка─────────┘
 *                       │
 *                       └── следующий запрос ──▶ Reloading
 *
 * В коде это одно поле: `snapshot` — либо готовый снимок (Ready), либо
 * `null` (Loading или Unavailable). Плюс `reloading` — промис идущей
 * загрузки, общий для всех ждущих запросов.
 *
 * Главное правило: при неудачной перезагрузке старый снимок ВЫБРАСЫВАЕТСЯ.
 * Спека: «если новая версия не загрузилась, старые правила не используются».
 * Иначе снятая администратором роль продолжала бы действовать, пока БД
 * не починится.
 */
@Injectable()
export class PolicyStore {
  private readonly logger = new Logger(PolicyStore.name);
  private snapshot: PolicySnapshot | null = null;
  private reloading: Promise<PolicySnapshot> | null = null;

  constructor(
    private readonly dataSource: DataSource,
    private readonly audit: AuditLogger,
  ) {}

  /**
   * Снимок, построенный не раньше версии `version` из БД.
   *
   * - Версии совпали — отдаём текущий снимок, без запросов к БД.
   * - Не совпали или снимка нет — перезагружаем. После перезагрузки
   *   версия снимка может оказаться даже НОВЕЕ `version` (политику успели
   *   изменить ещё раз). Это нормально: версия только растёт, новее —
   *   значит актуальнее.
   *
   * Ошибка загрузки → 503 `authorization_unavailable`.
   */
  async snapshotFor(version: number): Promise<PolicySnapshot> {
    const current = this.snapshot;
    if (current && current.version === version) return current;
    try {
      return await this.reload();
    } catch {
      throw authorizationUnavailableError();
    }
  }

  /** Readiness: текущая версия БД загружена (при необходимости загружает). */
  async ensureCurrent(): Promise<void> {
    const version = await readVersion(this.dataSource.manager);
    await this.snapshotFor(version);
  }

  /**
   * Перезагрузка с «single-flight»: если загрузка уже идёт, новые запросы
   * не запускают свою, а ждут ту же. Без этого после изменения политики
   * сотня одновременных запросов устроила бы сотню полных загрузок.
   */
  reload(): Promise<PolicySnapshot> {
    this.reloading ??= this.load().finally(() => {
      this.reloading = null;
    });
    return this.reloading;
  }

  private async load(): Promise<PolicySnapshot> {
    const previous = this.snapshot?.version ?? null;
    try {
      const rows = await this.dataSource.transaction(
        'REPEATABLE READ',
        readPolicyRows,
      );
      const snapshot = buildPolicySnapshot(rows);
      // Атомарная замена: одно присваивание ссылки. Проверки, начатые
      // раньше, доработают со старым объектом, новые возьмут этот.
      this.snapshot = snapshot;
      this.audit.info('rbac.policy.reloaded', {
        previousVersion: previous,
        version: snapshot.version,
      });
      return snapshot;
    } catch (error: unknown) {
      this.snapshot = null;
      this.audit.warn('rbac.policy.reload_failed', {
        previousVersion: previous,
        reason: error instanceof Error ? error.name : 'unknown',
      });
      // Подробности (текст ошибки, стек) — в обычный лог для разработчика.
      // В аудите только тип: сообщение драйвера может содержать данные.
      this.logger.error({ err: error }, 'RBAC policy reload failed');
      throw error;
    }
  }
}

/** `SELECT version` единственной строки. Нет строки — политика недоступна. */
export async function readVersion(manager: EntityManager): Promise<number> {
  const rows: { version: string }[] = await manager.query(
    'SELECT version FROM rbac_policy_state WHERE id = $1',
    [POLICY_STATE_ID],
  );
  if (rows.length === 0) throw new Error('rbac_policy_state row is missing');
  return Number(rows[0].version);
}

/**
 * Читает все таблицы политики ВНУТРИ одной транзакции REPEATABLE READ.
 *
 * Зачем уровень изоляции. По умолчанию PostgreSQL работает в READ COMMITTED:
 * КАЖДЫЙ запрос видит данные на момент своего начала. Шесть запросов подряд
 * могли бы увидеть разные состояния: версию 7 и назначения из версии 8, или
 * назначение без его действий. REPEATABLE READ фиксирует один снимок данных
 * на первую команду транзакции, и все шесть запросов видят одно и то же
 * согласованное состояние. Транзакция только читает, поэтому ошибок
 * сериализации у неё не бывает.
 */
async function readPolicyRows(manager: EntityManager): Promise<PolicyRows> {
  await manager.query('SET TRANSACTION READ ONLY');
  // Запросы последовательно, не через Promise.all: у транзакции одно
  // соединение, и параллельные запросы в нём всё равно встали бы в очередь
  // (драйвер `pg` к тому же предупреждает о таком использовании).
  const version = await readVersion(manager);
  const roles: PolicyRows['roles'] = await manager.query(
    'SELECT id FROM roles',
  );
  const permissions: PolicyRows['permissions'] = await manager.query(
    'SELECT id, name FROM permissions',
  );
  const permissionActions: PolicyRows['permissionActions'] =
    await manager.query(
      'SELECT id, permission_id AS "permissionId", name FROM permission_actions',
    );
  const grants: PolicyRows['grants'] = await manager.query(
    `SELECT id, role_id AS "roleId", permission_id AS "permissionId",
            all_actions AS "allActions"
       FROM grants`,
  );
  const grantActions: PolicyRows['grantActions'] = await manager.query(
    `SELECT grant_id AS "grantId",
            permission_action_id AS "permissionActionId"
       FROM grant_actions`,
  );
  return {
    version,
    roles,
    permissions,
    permissionActions,
    grants,
    grantActions,
  };
}
