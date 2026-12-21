import { DataSource, EntityManager } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { AppException } from '@/core/errors/app.exception';
import { PolicyStore } from './policy-store';

/**
 * Фейковая БД: отвечает на SQL загрузчика по началу текста запроса.
 * `version` и `fail` меняются по ходу теста.
 */
function fakeDb() {
  const db = {
    version: '1',
    fail: false,
    loads: 0,
    query(sql: string): Promise<unknown[]> {
      if (db.fail) return Promise.reject(new Error('connection lost'));
      if (sql.startsWith('SET TRANSACTION')) return Promise.resolve([]);
      if (sql.startsWith('SELECT version')) {
        return Promise.resolve([{ version: db.version }]);
      }
      if (sql.startsWith('SELECT id FROM roles')) {
        return Promise.resolve([{ id: 'r1' }]);
      }
      return Promise.resolve([]);
    },
  };
  const manager = {
    query: (sql: string) => db.query(sql),
  } as unknown as EntityManager;
  const dataSource = {
    manager,
    transaction: async (
      _isolation: string,
      run: (m: EntityManager) => Promise<unknown>,
    ) => {
      db.loads += 1;
      return run(manager);
    },
  } as unknown as DataSource;
  return { db, dataSource };
}

describe('PolicyStore', () => {
  const audit = { info: jest.fn(), warn: jest.fn() } as unknown as AuditLogger;

  beforeEach(() => jest.clearAllMocks());

  it('версия совпала — повторной загрузки нет', async () => {
    const { db, dataSource } = fakeDb();
    const store = new PolicyStore(dataSource, audit);
    const first = await store.snapshotFor(1);
    const second = await store.snapshotFor(1);
    expect(second).toBe(first);
    expect(db.loads).toBe(1);
  });

  it('версия изменилась — перезагрузка и новый объект снимка', async () => {
    const { db, dataSource } = fakeDb();
    const store = new PolicyStore(dataSource, audit);
    const first = await store.snapshotFor(1);
    db.version = '2';
    const second = await store.snapshotFor(2);
    expect(second.version).toBe(2);
    expect(second).not.toBe(first);
    expect(audit.info).toHaveBeenCalledWith('rbac.policy.reloaded', {
      previousVersion: 1,
      version: 2,
    });
  });

  it('single-flight: параллельные запросы ждут одну загрузку', async () => {
    const { db, dataSource } = fakeDb();
    const store = new PolicyStore(dataSource, audit);
    await Promise.all([1, 2, 3, 4].map(() => store.snapshotFor(1)));
    expect(db.loads).toBe(1);
  });

  it('ошибка перезагрузки → 503, старый снимок выброшен; потом восстановление', async () => {
    const { db, dataSource } = fakeDb();
    const store = new PolicyStore(dataSource, audit);
    await store.snapshotFor(1);

    db.fail = true;
    const error = await store.snapshotFor(2).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AppException);
    expect((error as AppException).getStatus()).toBe(503);
    expect((error as AppException).code).toBe('authorization_unavailable');
    expect(audit.warn).toHaveBeenCalledWith(
      'rbac.policy.reload_failed',
      expect.objectContaining({ previousVersion: 1 }),
    );

    // Старой версии больше нет: даже запрос «по версии 1» идёт в БД и падает.
    await expect(store.snapshotFor(1)).rejects.toBeInstanceOf(AppException);

    // БД вернулась — следующий запрос загрузит снимок сам.
    db.fail = false;
    db.version = '2';
    await expect(store.snapshotFor(2)).resolves.toMatchObject({ version: 2 });
  });

  it('ensureCurrent читает версию из БД и загружает снимок', async () => {
    const { db, dataSource } = fakeDb();
    const store = new PolicyStore(dataSource, audit);
    db.version = '7';
    await store.ensureCurrent();
    await expect(store.snapshotFor(7)).resolves.toMatchObject({ version: 7 });
    expect(db.loads).toBe(1);
  });

  it('нет строки версии → ошибка (readiness: down)', async () => {
    const { db, dataSource } = fakeDb();
    db.query = () => Promise.resolve([]);
    const store = new PolicyStore(dataSource, audit);
    await expect(store.ensureCurrent()).rejects.toThrow(
      'rbac_policy_state row is missing',
    );
  });
});
