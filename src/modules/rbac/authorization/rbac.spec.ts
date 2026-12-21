import { DataSource } from 'typeorm';

import { AppException } from '@/core/errors/app.exception';
import { buildPolicySnapshot } from '@/modules/rbac/policy/policy-snapshot';
import { PolicyStore } from '@/modules/rbac/policy/policy-store';
import { RbacService } from './rbac.service';

const snapshot = buildPolicySnapshot({
  version: 5,
  roles: [{ id: 'r-user' }],
  permissions: [{ id: 'p', name: 'users' }],
  permissionActions: [{ id: 'a', permissionId: 'p', name: 'read' }],
  grants: [{ id: 'g', roleId: 'r-user', permissionId: 'p', allActions: true }],
  grantActions: [],
});

function service(rows: unknown[] | Error) {
  const dataSource = {
    query: jest.fn(() =>
      rows instanceof Error ? Promise.reject(rows) : Promise.resolve(rows),
    ),
  } as unknown as DataSource;
  const policy = {
    snapshotFor: jest.fn(() => Promise.resolve(snapshot)),
  } as unknown as PolicyStore;
  return { rbac: new RbacService(dataSource, policy), policy };
}

const status = (error: unknown) => (error as AppException).getStatus();

describe('RbacService.authorize', () => {
  it('роль даёт право → без исключения; версия из БД уходит в PolicyStore', async () => {
    const { rbac, policy } = service([{ version: '5', roleIds: ['r-user'] }]);
    await expect(
      rbac.authorize('u1', { permission: 'users', action: 'read' }),
    ).resolves.toBeUndefined();
    expect(policy.snapshotFor).toHaveBeenCalledWith(5);
  });

  it('нет совпадения → 403 permission_denied без подробностей', async () => {
    const { rbac } = service([{ version: '5', roleIds: [] }]);
    const error = await rbac
      .authorize('u1', { permission: 'users', action: 'read' })
      .catch((e: unknown) => e);
    expect(status(error)).toBe(403);
    expect((error as AppException).getResponse()).toEqual({
      code: 'permission_denied',
      message: 'Access denied',
    });
  });

  it('БД недоступна → 503, а не разрешение и не 403', async () => {
    const { rbac } = service(new Error('ECONNREFUSED'));
    const error = await rbac
      .authorize('u1', { permission: 'users', action: 'read' })
      .catch((e: unknown) => e);
    expect(status(error)).toBe(503);
  });

  it('нет строки версии → 503', async () => {
    const { rbac } = service([]);
    const error = await rbac
      .authorize('u1', { permission: 'users', action: 'read' })
      .catch((e: unknown) => e);
    expect(status(error)).toBe(503);
  });
});
