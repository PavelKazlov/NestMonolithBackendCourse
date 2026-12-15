import { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { DataSource } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { AppException } from '@/core/errors/app.exception';
import { buildPolicySnapshot } from '@/modules/rbac/policy/policy-snapshot';
import { PolicyStore } from '@/modules/rbac/policy/policy-store';
import { policyUnavailableError } from '@/modules/rbac/rbac.errors';
import { Authorize } from './authorize.decorator';
import { RbacGuard } from './rbac.guard';
import { PERMISSION_REQUIREMENT, RbacService } from './rbac.service';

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

  it('нет совпадения → 403 forbidden без подробностей', async () => {
    const { rbac } = service([{ version: '5', roleIds: [] }]);
    const error = await rbac
      .authorize('u1', { permission: 'users', action: 'read' })
      .catch((e: unknown) => e);
    expect(status(error)).toBe(403);
    expect((error as AppException).getResponse()).toEqual({
      code: 'forbidden',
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

describe('RbacGuard', () => {
  class Handlers {
    @Authorize('users', 'read')
    guarded() {}
    plain() {}
  }

  const audit = { warn: jest.fn(), info: jest.fn() };
  const rbac = { authorize: jest.fn() };
  const guard = new RbacGuard(
    new Reflector(),
    rbac as unknown as RbacService,
    audit as unknown as AuditLogger,
  );

  function context(
    handler: keyof Handlers,
    auth?: { userId: string },
  ): ExecutionContext {
    return {
      getHandler: () => Handlers.prototype[handler],
      getClass: () => Handlers,
      switchToHttp: () => ({ getRequest: () => ({ auth }) }),
    } as unknown as ExecutionContext;
  }

  beforeEach(() => jest.clearAllMocks());

  it('метаданные @Authorize читаются: требование уходит в authorize()', async () => {
    rbac.authorize.mockResolvedValue(undefined);
    await expect(
      guard.canActivate(context('guarded', { userId: 'u1' })),
    ).resolves.toBe(true);
    expect(rbac.authorize).toHaveBeenCalledWith('u1', {
      permission: 'users',
      action: 'read',
    });
  });

  it('отказ → 403 и аудит rbac.access.denied с actorUserId, правом и операцией', async () => {
    rbac.authorize.mockRejectedValue(
      new AppException(403, 'forbidden', 'Access denied'),
    );
    await expect(
      guard.canActivate(context('guarded', { userId: 'u1' })),
    ).rejects.toBeInstanceOf(AppException);
    expect(audit.warn).toHaveBeenCalledWith('rbac.access.denied', {
      actorUserId: 'u1',
      permission: 'users',
      action: 'read',
      operation: 'Handlers.guarded',
    });
  });

  it('политика недоступна → 503 и аудит rbac.access.unavailable', async () => {
    rbac.authorize.mockRejectedValue(policyUnavailableError());
    await expect(
      guard.canActivate(context('guarded', { userId: 'u1' })),
    ).rejects.toBeInstanceOf(AppException);
    expect(audit.warn).toHaveBeenCalledWith(
      'rbac.access.unavailable',
      expect.objectContaining({ actorUserId: 'u1' }),
    );
  });

  it('нет требования → 403 (запрет по умолчанию), authorize не вызывается', async () => {
    const error = await guard
      .canActivate(context('plain', { userId: 'u1' }))
      .catch((e: unknown) => e);
    expect(status(error)).toBe(403);
    expect(rbac.authorize).not.toHaveBeenCalled();
  });

  it('нет userId (AccessGuard не стоял раньше) — ошибка программиста', async () => {
    await expect(guard.canActivate(context('guarded'))).rejects.toThrow(
      'RbacGuard requires AccessGuard to run first',
    );
  });
});

describe('@Authorize', () => {
  it('ставит метаданные требования', () => {
    class Target {
      @Authorize('users', 'delete_any')
      remove() {}
    }
    expect(
      Reflect.getMetadata(PERMISSION_REQUIREMENT, Target.prototype.remove),
    ).toEqual({ permission: 'users', action: 'delete_any' });
  });

  it.each([
    ['Users', 'read'],
    ['users', 'read any'],
    ['users', ''],
  ])('ненормализованное имя %s@%s — ошибка при объявлении', (p, a) => {
    expect(() => Authorize(p, a)).toThrow('is not a normalized RBAC name');
  });
});
