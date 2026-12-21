import { Controller, Get } from '@nestjs/common';
import { NestFastifyApplication } from '@nestjs/platform-fastify';
import jwt from 'jsonwebtoken';
import { randomUUID } from 'node:crypto';
import { DataSource } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { PasswordHasher } from '@/modules/auth/password/password-hasher';
import { Authorize } from '@/modules/authorization/route-access';
import { RbacBootstrap } from '@/modules/rbac/rbac-bootstrap';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { UserStatus } from '@/modules/users/user.entity';
import { UsersService } from '@/modules/users/users.service';
import { createUser } from './utils/auth-helpers';
import { createTestApp } from './utils/create-test-app';

/**
 * Защищённые операции ТОЛЬКО для тестов: настоящих (профиль, список
 * пользователей) ещё нет, они появятся в 1.4–1.7. Каждый маршрут требует
 * своё `permission@action`.
 */
@Controller('test-rbac')
class ProbeController {
  @Get('read')
  @Authorize('users', 'read')
  read() {
    return { ok: true };
  }

  @Get('list')
  @Authorize('users', 'list')
  list() {
    return { ok: true };
  }

  @Get('delete-any')
  @Authorize('users', 'delete_any')
  deleteAny() {
    return { ok: true };
  }

  @Get('export')
  @Authorize('users', 'export')
  export() {
    return { ok: true };
  }
}

type Res = Awaited<ReturnType<NestFastifyApplication['inject']>>;

describe('RBAC 1.1 (e2e)', () => {
  let app: NestFastifyApplication;
  let db: DataSource;
  let adminId: string;
  let userId: string;
  /** Имя → id ролей и разрешений после начальной загрузки. */
  let roles: Record<string, string>;
  let permissions: Record<string, string>;

  beforeAll(async () => {
    app = await createTestApp(undefined, {
      imports: [RbacModule],
      controllers: [ProbeController],
    });
    db = app.get(DataSource);
  });

  afterAll(async () => {
    await app.close();
  });

  /**
   * Чистая политика перед каждым тестом. Версию увеличиваем: иначе процесс
   * мог бы принять пустые таблицы за прежний снимок с тем же номером.
   */
  async function resetRbac() {
    await db.query('TRUNCATE users CASCADE');
    await db.query(
      'TRUNCATE grant_actions, grants, permission_actions, permissions, roles, user_roles',
    );
    await db.query('UPDATE rbac_policy_state SET version = version + 1');
  }

  const version = async () =>
    Number(
      (await db.query('SELECT version FROM rbac_policy_state'))[0].version,
    );

  /** Имена ролей пользователя прямо из БД. */
  async function roleNamesOf(id: string): Promise<string[]> {
    const rows: { name: string }[] = await db.query(
      `SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
        WHERE ur.user_id = $1`,
      [id],
    );
    return rows.map((row) => row.name);
  }

  /** Access JWT для пользователя: тест RBAC не зависит от сценария входа. */
  const cookiesOf = (id: string) => ({
    access_token: jwt.sign(
      {
        sub: id,
        iss: process.env.JWT_ISSUER,
        aud: process.env.JWT_AUDIENCE,
        token_use: 'access',
      },
      process.env.JWT_ACCESS_SECRET!,
      { algorithm: 'HS256', expiresIn: 900 },
    ),
  });

  const call = (
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    url: string,
    as?: string,
    payload?: object,
  ): Promise<Res> =>
    app.inject({
      method,
      url,
      cookies: as ? cookiesOf(as) : {},
      ...(payload ? { payload } : {}),
    });
  const admin = (
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    url: string,
    payload?: object,
  ) => call(method, `/admin/rbac/${url}`, adminId, payload);

  const expectError = (res: Res, status: number, code: string) => {
    expect(res.statusCode).toBe(status);
    expect(res.json()).toMatchObject({ code });
  };

  beforeEach(async () => {
    await resetRbac();
    adminId = await createUser(app, 'admin@example.com');
    userId = await createUser(app, 'user@example.com');
    await app.get(RbacBootstrap).run(adminId);

    const roleList = (await admin('GET', 'roles')).json<
      { id: string; name: string }[]
    >();
    roles = Object.fromEntries(roleList.map((r) => [r.name, r.id]));
    const permissionList = (await admin('GET', 'permissions')).json<
      { id: string; name: string }[]
    >();
    permissions = Object.fromEntries(permissionList.map((p) => [p.name, p.id]));
  });

  // ───────────────────────── начальная загрузка ─────────────────────────

  describe('начальная загрузка', () => {
    it('создаёт роли, разрешения и назначения из спеки', async () => {
      expect(Object.keys(roles).sort()).toEqual(['admin', 'user']);
      const perms = (await admin('GET', 'permissions')).json<
        { name: string; actions: string[] }[]
      >();
      expect(perms).toEqual([
        expect.objectContaining({ name: 'rbac', actions: ['manage'] }),
        expect.objectContaining({
          name: 'users',
          actions: [
            'delete',
            'delete_any',
            'list',
            'read',
            'read_any',
            'update',
            'update_any',
          ],
        }),
      ]);

      const grants = (await admin('GET', 'grants')).json<
        {
          roleId: string;
          permissionId: string;
          allActions: boolean;
          actions: string[];
        }[]
      >();
      expect(grants).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            roleId: roles.user,
            permissionId: permissions.users,
            allActions: false,
            actions: ['delete', 'read', 'update'],
          }),
          expect.objectContaining({
            roleId: roles.admin,
            permissionId: permissions.rbac,
            allActions: false,
            actions: ['manage'],
          }),
          expect.objectContaining({
            roleId: roles.admin,
            permissionId: permissions.users,
            allActions: true,
            actions: [],
          }),
        ]),
      );
      expect(grants).toHaveLength(3);
    });

    it('admin получает admin; active без ролей — user; pending — ничего', async () => {
      await resetRbac();
      const a = await createUser(app, 'a@example.com');
      const active = await createUser(app, 'b@example.com');
      const pending = await createUser(
        app,
        'c@example.com',
        UserStatus.Pending,
      );
      const outcome = await app.get(RbacBootstrap).run(a);
      expect(outcome).toMatchObject({ kind: 'seeded', defaultRoleAssigned: 1 });

      expect(await roleNamesOf(a)).toEqual(['admin']);
      expect(await roleNamesOf(active)).toEqual(['user']);
      expect(await roleNamesOf(pending)).toEqual([]);
    });

    it('повторный запуск ничего не меняет и не переназначает роли', async () => {
      await admin('PUT', `users/${userId}/roles`, { roleIds: [] });
      const before = await version();
      expect(await app.get(RbacBootstrap).run(adminId)).toEqual({
        kind: 'not_empty',
      });
      expect(await version()).toBe(before);
      expect(
        (await admin('GET', `users/${userId}/roles`)).json(),
      ).toMatchObject({ roleIds: [] });
    });

    it('без администратора загрузка не выполняется: конфигурация остаётся пустой', async () => {
      await resetRbac();
      const bootstrap = app.get(RbacBootstrap);
      expect(await bootstrap.run(undefined)).toEqual({
        kind: 'admin_not_configured',
      });
      expect(await bootstrap.run(randomUUID())).toEqual({
        kind: 'admin_not_found',
      });
      expect(await db.query('SELECT 1 FROM roles')).toHaveLength(0);
    });
  });

  // ───────────────────────── проверка доступа ─────────────────────────

  describe('authorize', () => {
    it('нет сессии → 401 до RBAC, а не 403', async () => {
      expectError(await call('GET', '/test-rbac/read'), 401, 'invalid_session');
      expectError(
        await call('GET', '/admin/rbac/roles'),
        401,
        'invalid_session',
      );
    });

    it('роль user: свой профиль можно, список всех — 403 без подробностей', async () => {
      expect((await call('GET', '/test-rbac/read', userId)).statusCode).toBe(
        200,
      );
      const res = await call('GET', '/test-rbac/list', userId);
      expect(res.statusCode).toBe(403);
      expect(Object.keys(res.json<object>()).sort()).toEqual([
        'code',
        'message',
        'requestId',
      ]);
      expect(res.json()).toMatchObject({ code: 'permission_denied' });
    });

    it('admin: все действия users, включая delete_any', async () => {
      expect(
        (await call('GET', '/test-rbac/delete-any', adminId)).statusCode,
      ).toBe(200);
    });

    it('объединение ролей: вторая роль добавляет users@list', async () => {
      const viewer = (await admin('POST', 'roles', { name: 'viewer' })).json<{
        id: string;
      }>().id;
      await admin('POST', 'grants', {
        roleId: viewer,
        permissionId: permissions.users,
        actions: ['list'],
      });
      await admin('PUT', `users/${userId}/roles`, {
        roleIds: [roles.user, viewer],
      });
      expect((await call('GET', '/test-rbac/list', userId)).statusCode).toBe(
        200,
      );
      expect((await call('GET', '/test-rbac/read', userId)).statusCode).toBe(
        200,
      );
    });

    it('без ролей — всё запрещено; изменение действует без нового входа', async () => {
      const token = cookiesOf(userId); // один и тот же access до и после
      const probe = () =>
        app.inject({ method: 'GET', url: '/test-rbac/read', cookies: token });

      expect((await probe()).statusCode).toBe(200);
      await admin('PUT', `users/${userId}/roles`, { roleIds: [] });
      expect((await probe()).statusCode).toBe(403);
      await admin('PUT', `users/${userId}/roles`, { roleIds: [roles.user] });
      expect((await probe()).statusCode).toBe(200);
    });

    it('новое действие: «все действия» admin его получают, явный список user — нет', async () => {
      expectError(
        await call('GET', '/test-rbac/export', adminId),
        403,
        'permission_denied',
      );
      await admin('PUT', `permissions/${permissions.users}`, {
        name: 'users',
        actions: [
          'read',
          'read_any',
          'update',
          'update_any',
          'delete',
          'delete_any',
          'list',
          'export',
        ],
      });
      expect((await call('GET', '/test-rbac/export', adminId)).statusCode).toBe(
        200,
      );
      expectError(
        await call('GET', '/test-rbac/export', userId),
        403,
        'permission_denied',
      );
    });

    it('без rbac@manage: admin API → 403 даже для несуществующего id (не 404)', async () => {
      expectError(
        await call('GET', `/admin/rbac/users/${randomUUID()}/roles`, userId),
        403,
        'permission_denied',
      );
      // Валидация тела тоже не выполняется: guard раньше pipes.
      expectError(
        await call('POST', '/admin/rbac/roles', userId, { name: '!!!' }),
        403,
        'permission_denied',
      );
    });

    it('отказ пишется в аудит: actorUserId, право и операция', async () => {
      const warn = jest.spyOn(app.get(AuditLogger), 'warn');
      await call('GET', '/test-rbac/list', userId);
      expect(warn).toHaveBeenCalledWith('authz.denied', {
        category: 'permission_denied',
        actorUserId: userId,
        permission: 'users',
        action: 'list',
        operation: 'ProbeController.list',
        policyVersion: await version(),
      });
      warn.mockRestore();
    });

    it('испорченная политика → 503, старый снимок не используется; после исправления — снова работает', async () => {
      // «Все действия» + явная строка — противоречие, которое БД не ловит.
      const [{ id: actionId }] = await db.query(
        `SELECT id FROM permission_actions WHERE permission_id = $1 AND name = 'read'`,
        [permissions.users],
      );
      const [{ id: grantId }] = await db.query(
        'SELECT id FROM grants WHERE role_id = $1 AND all_actions',
        [roles.admin],
      );
      await db.query(
        'INSERT INTO grant_actions (grant_id, permission_action_id) VALUES ($1, $2)',
        [grantId, actionId],
      );
      await db.query('UPDATE rbac_policy_state SET version = version + 1');

      expectError(
        await call('GET', '/test-rbac/read', userId),
        503,
        'authorization_unavailable',
      );
      const ready = await app.inject({ method: 'GET', url: '/health/ready' });
      expect(ready.statusCode).toBe(503);
      expect(ready.json()).toMatchObject({ checks: { rbac: 'down' } });

      await db.query('DELETE FROM grant_actions WHERE grant_id = $1', [
        grantId,
      ]);
      await db.query('UPDATE rbac_policy_state SET version = version + 1');
      expect((await call('GET', '/test-rbac/read', userId)).statusCode).toBe(
        200,
      );
    });
  });

  // ───────────────────────────── роли ─────────────────────────────

  describe('/admin/rbac/roles', () => {
    it('создание: нормализация, 201, версия + 1, аудит с новой версией', async () => {
      const info = jest.spyOn(app.get(AuditLogger), 'info');
      const before = await version();
      const res = await admin('POST', 'roles', {
        name: '  Support ',
        description: '   ',
      });
      expect(res.statusCode).toBe(201);
      expect(res.json()).toEqual({
        id: expect.any(String),
        name: 'support',
        description: null,
        createdAt: expect.any(String),
        updatedAt: expect.any(String),
      });
      expect(await version()).toBe(before + 1);
      expect(info).toHaveBeenCalledWith('rbac.role.create', {
        actorUserId: adminId,
        entityType: 'role',
        operation: 'create',
        entityId: res.json<{ id: string }>().id,
        policyVersion: before + 1,
        result: 'success',
      });
      info.mockRestore();
    });

    it('занятое имя → 409, версия не меняется (откат транзакции)', async () => {
      const before = await version();
      expectError(
        await admin('POST', 'roles', { name: 'ADMIN' }),
        409,
        'role_name_taken',
      );
      expect(await version()).toBe(before);
    });

    it('невалидное имя и лишнее поле → 400', async () => {
      expectError(
        await admin('POST', 'roles', { name: '1-bad' }),
        400,
        'validation_failed',
      );
      expectError(
        await admin('POST', 'roles', { name: 'ok', permissions: ['x'] }),
        400,
        'validation_failed',
      );
    });

    it('PUT заменяет поля целиком: без description → null', async () => {
      const id = (
        await admin('POST', 'roles', { name: 'support', description: 'L1' })
      ).json<{ id: string }>().id;
      const res = await admin('PUT', `roles/${id}`, { name: 'support-l2' });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({
        name: 'support-l2',
        description: null,
      });
    });

    it('PUT/DELETE несуществующей → 404; невалидный id → 400', async () => {
      expectError(
        await admin('PUT', `roles/${randomUUID()}`, { name: 'x' }),
        404,
        'role_not_found',
      );
      expectError(
        await admin('DELETE', `roles/${randomUUID()}`),
        404,
        'role_not_found',
      );
      expectError(
        await admin('DELETE', 'roles/not-a-uuid'),
        400,
        'validation_failed',
      );
    });

    it('удаление: неиспользуемая → 204; с пользователями или назначениями → 409', async () => {
      const free = (await admin('POST', 'roles', { name: 'free' })).json<{
        id: string;
      }>().id;
      const res = await admin('DELETE', `roles/${free}`);
      expect(res.statusCode).toBe(204);
      expect(res.body).toBe('');

      expectError(
        await admin('DELETE', `roles/${roles.user}`),
        409,
        'role_in_use',
      );

      const granted = (await admin('POST', 'roles', { name: 'granted' })).json<{
        id: string;
      }>().id;
      await admin('POST', 'grants', {
        roleId: granted,
        permissionId: permissions.users,
      });
      expectError(
        await admin('DELETE', `roles/${granted}`),
        409,
        'role_in_use',
      );
    });
  });

  // ─────────────────────────── разрешения ───────────────────────────

  describe('/admin/rbac/permissions', () => {
    it('создание: действия нормализованы и отсортированы', async () => {
      const res = await admin('POST', 'permissions', {
        name: 'Files',
        actions: ['Write', ' read'],
      });
      expect(res.statusCode).toBe(201);
      expect(res.json()).toMatchObject({
        name: 'files',
        description: null,
        actions: ['read', 'write'],
      });
    });

    it('пустой или повторяющийся набор действий → 400', async () => {
      expectError(
        await admin('POST', 'permissions', { name: 'files', actions: [] }),
        400,
        'validation_failed',
      );
      expectError(
        await admin('POST', 'permissions', {
          name: 'files',
          actions: ['read', 'READ'],
        }),
        400,
        'validation_failed',
      );
    });

    it('занятое имя → 409', async () => {
      expectError(
        await admin('POST', 'permissions', { name: 'users', actions: ['x'] }),
        409,
        'permission_name_taken',
      );
    });

    it('удаление действия из явного назначения → 409; из «всех действий» — можно', async () => {
      const files = (
        await admin('POST', 'permissions', {
          name: 'files',
          actions: ['read', 'write', 'purge'],
        })
      ).json<{ id: string }>().id;
      await admin('POST', 'grants', {
        roleId: roles.user,
        permissionId: files,
        actions: ['read'],
      });
      await admin('POST', 'grants', {
        roleId: roles.admin,
        permissionId: files,
      });

      const conflict = await admin('PUT', `permissions/${files}`, {
        name: 'files',
        actions: ['write'],
      });
      expectError(conflict, 409, 'action_in_use');
      expect(conflict.json()).toMatchObject({ actions: ['read'] });

      // purge есть только у admin («все действия») — удалить можно.
      const ok = await admin('PUT', `permissions/${files}`, {
        name: 'files',
        actions: ['read', 'write'],
      });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toMatchObject({ actions: ['read', 'write'] });
    });

    it('PUT сохраняет id оставшихся действий: явное назначение не ломается', async () => {
      await admin('PUT', `permissions/${permissions.users}`, {
        name: 'users',
        description: 'Пользователи',
        actions: [
          'read',
          'update',
          'delete',
          'list',
          'read_any',
          'update_any',
          'delete_any',
          'export',
        ],
      });
      expect((await call('GET', '/test-rbac/read', userId)).statusCode).toBe(
        200,
      );
    });

    it('удаление: с назначениями → 409, без — 204 (действия удаляются каскадом)', async () => {
      expectError(
        await admin('DELETE', `permissions/${permissions.users}`),
        409,
        'permission_in_use',
      );
      const tmp = (
        await admin('POST', 'permissions', { name: 'tmp', actions: ['a', 'b'] })
      ).json<{ id: string }>().id;
      expect((await admin('DELETE', `permissions/${tmp}`)).statusCode).toBe(
        204,
      );
      expect(
        await db.query(
          'SELECT 1 FROM permission_actions WHERE permission_id = $1',
          [tmp],
        ),
      ).toHaveLength(0);
    });

    it('404 для несуществующего', async () => {
      expectError(
        await admin('PUT', `permissions/${randomUUID()}`, {
          name: 'x',
          actions: ['a'],
        }),
        404,
        'permission_not_found',
      );
    });
  });

  // ─────────────────────────── назначения ───────────────────────────

  describe('/admin/rbac/grants', () => {
    let support: string;

    beforeEach(async () => {
      support = (await admin('POST', 'roles', { name: 'support' })).json<{
        id: string;
      }>().id;
    });

    it('без actions и с пустым массивом — «все действия»', async () => {
      const res = await admin('POST', 'grants', {
        roleId: support,
        permissionId: permissions.users,
        actions: [],
      });
      expect(res.statusCode).toBe(201);
      expect(res.json()).toMatchObject({
        roleId: support,
        permissionId: permissions.users,
        allActions: true,
        actions: [],
      });
    });

    it('явный список: нормализован и отсортирован', async () => {
      const res = await admin('POST', 'grants', {
        roleId: support,
        permissionId: permissions.users,
        actions: ['READ_ANY', 'list'],
      });
      expect(res.json()).toMatchObject({
        allActions: false,
        actions: ['list', 'read_any'],
      });
    });

    it('действие не из разрешения → 400; нет роли или разрешения → 404', async () => {
      expectError(
        await admin('POST', 'grants', {
          roleId: support,
          permissionId: permissions.users,
          actions: ['manage'],
        }),
        400,
        'action_not_in_permission',
      );
      expectError(
        await admin('POST', 'grants', {
          roleId: randomUUID(),
          permissionId: permissions.users,
        }),
        404,
        'role_not_found',
      );
      expectError(
        await admin('POST', 'grants', {
          roleId: support,
          permissionId: randomUUID(),
        }),
        404,
        'permission_not_found',
      );
    });

    it('вторая пара «роль + разрешение» → 409', async () => {
      expectError(
        await admin('POST', 'grants', {
          roleId: roles.user,
          permissionId: permissions.users,
        }),
        409,
        'grant_exists',
      );
    });

    it('PUT заменяет действия; DELETE → 204, потом 404', async () => {
      const id = (
        await admin('POST', 'grants', {
          roleId: support,
          permissionId: permissions.users,
          actions: ['read'],
        })
      ).json<{ id: string }>().id;
      const replaced = await admin('PUT', `grants/${id}`, {
        roleId: support,
        permissionId: permissions.users,
        actions: ['list'],
      });
      expect(replaced.statusCode).toBe(200);
      expect(replaced.json()).toMatchObject({ id, actions: ['list'] });

      expect((await admin('DELETE', `grants/${id}`)).statusCode).toBe(204);
      expectError(
        await admin('DELETE', `grants/${id}`),
        404,
        'grant_not_found',
      );
    });
  });

  // ─────────────────────── роли пользователя ───────────────────────

  describe('/admin/rbac/users/{id}/roles', () => {
    it('GET: id ролей; несуществующий пользователь → 404', async () => {
      expect((await admin('GET', `users/${userId}/roles`)).json()).toEqual({
        userId,
        roleIds: [roles.user],
      });
      expectError(
        await admin('GET', `users/${randomUUID()}/roles`),
        404,
        'user_not_found',
      );
    });

    it('PUT: несуществующая роль → 404, повтор → 400', async () => {
      expectError(
        await admin('PUT', `users/${userId}/roles`, {
          roleIds: [randomUUID()],
        }),
        404,
        'role_not_found',
      );
      expectError(
        await admin('PUT', `users/${userId}/roles`, {
          roleIds: [roles.user, roles.user],
        }),
        400,
        'validation_failed',
      );
    });
  });

  // ─────────────────── инвариант «остался rbac@manage» ───────────────────

  describe('последний носитель rbac@manage', () => {
    it.each([
      [
        'снять admin с себя',
        () => admin('PUT', `users/${adminId}/roles`, { roleIds: [] }),
      ],
      [
        'переименовать разрешение rbac',
        () =>
          admin('PUT', `permissions/${permissions.rbac}`, {
            name: 'rbac2',
            actions: ['manage'],
          }),
      ],
    ])('%s → 409 last_rbac_manager, всё откатано', async (_name, act) => {
      const before = await version();
      expectError(await act(), 409, 'last_rbac_manager');
      expect(await version()).toBe(before);
      expect((await admin('GET', 'roles')).statusCode).toBe(200);
    });

    it('удалить назначение rbac@manage у admin → 409', async () => {
      const grants = (await admin('GET', 'grants')).json<
        { id: string; permissionId: string }[]
      >();
      const manage = grants.find((g) => g.permissionId === permissions.rbac)!;
      expectError(
        await admin('DELETE', `grants/${manage.id}`),
        409,
        'last_rbac_manager',
      );
    });

    it('если есть второй администратор — снять роль с себя можно', async () => {
      await admin('PUT', `users/${userId}/roles`, { roleIds: [roles.admin] });
      const res = await admin('PUT', `users/${adminId}/roles`, { roleIds: [] });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ userId: adminId, roleIds: [] });
      // Со следующего запроса бывший админ теряет доступ к API.
      expectError(await admin('GET', 'roles'), 403, 'permission_denied');
    });
  });

  // ─────────────────────── роль при активации ───────────────────────

  describe('роль user при переходе в active', () => {
    it('регистрация без подтверждения: роль в той же транзакции', async () => {
      const hash = await app.get(PasswordHasher).hash('секрет12');
      const user = await app
        .get(UsersService)
        .createActive('new@example.com', hash);
      expect(await roleNamesOf(user.id)).toEqual(['user']);
    });

    it('pending роли не получает; подтверждение назначает', async () => {
      const id = await createUser(app, 'p@example.com', UserStatus.Pending);
      expect(await roleNamesOf(id)).toEqual([]);
      await app.get(UsersService).activate(id);
      expect(await roleNamesOf(id)).toEqual(['user']);
      // Сразу получает доступ к своему профилю без отдельного назначения.
      expect((await call('GET', '/test-rbac/read', id)).statusCode).toBe(200);
    });

    it('роли user нет — активация всё равно проходит, без роли', async () => {
      await admin('PUT', `users/${userId}/roles`, { roleIds: [] });
      await db.query('DELETE FROM grants WHERE role_id = $1', [roles.user]);
      await admin('DELETE', `roles/${roles.user}`);
      const id = await createUser(app, 'q@example.com', UserStatus.Pending);
      await app.get(UsersService).activate(id);
      expect(await roleNamesOf(id)).toEqual([]);
    });
  });
});
