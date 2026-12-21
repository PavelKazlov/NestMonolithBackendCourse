import {
  Controller,
  Get,
  Headers,
  NotFoundException,
  Param,
  Post,
} from '@nestjs/common';
import { NestFastifyApplication } from '@nestjs/platform-fastify';
import jwt from 'jsonwebtoken';
import { DataSource } from 'typeorm';

import { CurrentUserId } from '@/modules/auth/session/current-user.decorator';
import { AuthorizationModule } from '@/modules/authorization/authorization.module';
import { OwnershipChecker } from '@/modules/authorization/ownership.checker';
import {
  Authorize,
  Public,
  Receipt,
} from '@/modules/authorization/route-access';
import { RouteAccessInspector } from '@/modules/authorization/route-access.inspector';
import { RbacBootstrap } from '@/modules/rbac/rbac-bootstrap';
import { createUser } from './utils/auth-helpers';
import { createTestApp } from './utils/create-test-app';

/** «Ресурсы» probe-контроллера: id → владелец. Заполняется в тесте. */
const docs = new Map<string, string>();

/**
 * Маршруты ТОЛЬКО для тестов 1.3: по одному на каждый вид декларации
 * и один намеренно без декларации.
 */
@Controller('test-authz')
class ProbeController {
  constructor(private readonly ownership: OwnershipChecker) {}

  @Get('open')
  @Public()
  open() {
    return { ok: true };
  }

  @Get('read')
  @Authorize('users', 'read')
  read(@CurrentUserId() userId: string) {
    return { userId };
  }

  @Post('change')
  @Authorize('users', 'read')
  change() {
    return { ok: true };
  }

  /** Требует `users@list`, которого у роли `user` нет. */
  @Post('list')
  @Authorize('users', 'list')
  list() {
    return { ok: true };
  }

  /** Разработчик «забыл» декларацию. */
  @Get('forgotten')
  forgotten() {
    return { leaked: true };
  }

  /** Квитанция + пара для вызова без заголовка (как статус удаления в 1.6). */
  @Get('status')
  @Receipt('Deletion-Receipt')
  @Authorize('users', 'delete_any')
  status(@Headers('deletion-receipt') receipt?: string) {
    return { via: receipt ? 'receipt' : 'session' };
  }

  /** RBAC → поиск ресурса (404) → владелец (403 ownership_denied). */
  @Get('docs/:id')
  @Authorize('users', 'update')
  doc(@CurrentUserId() userId: string, @Param('id') id: string) {
    const owner = docs.get(id);
    if (!owner) throw new NotFoundException();
    this.ownership.assertOwner(userId, owner, 'ProbeController.doc');
    return { id };
  }
}

type Res = Awaited<ReturnType<NestFastifyApplication['inject']>>;

describe('Authorization 1.3 (e2e)', () => {
  let app: NestFastifyApplication;
  let db: DataSource;
  let adminId: string;
  let userId: string;

  beforeAll(async () => {
    app = await createTestApp(undefined, {
      imports: [AuthorizationModule],
      controllers: [ProbeController],
    });
    db = app.get(DataSource);
  });

  afterAll(async () => {
    await app.close();
  });

  beforeEach(async () => {
    await db.query('TRUNCATE users CASCADE');
    await db.query(
      'TRUNCATE grant_actions, grants, permission_actions, permissions, roles, user_roles',
    );
    await db.query('UPDATE rbac_policy_state SET version = version + 1');
    adminId = await createUser(app, 'admin@example.com');
    userId = await createUser(app, 'user@example.com');
    // admin получает admin, остальные активные — роль user.
    await app.get(RbacBootstrap).run(adminId);
  });

  const access = (id: string) =>
    jwt.sign(
      {
        sub: id,
        iss: process.env.JWT_ISSUER,
        aud: process.env.JWT_AUDIENCE,
        token_use: 'access',
      },
      process.env.JWT_ACCESS_SECRET!,
      { algorithm: 'HS256', expiresIn: 900 },
    );

  const call = (
    method: 'GET' | 'POST',
    url: string,
    opts: {
      as?: string;
      token?: string;
      headers?: Record<string, string>;
    } = {},
  ): Promise<Res> => {
    const token = opts.token ?? (opts.as ? access(opts.as) : undefined);
    return app.inject({
      method,
      url: `/test-authz/${url}`,
      cookies: token ? { access_token: token } : {},
      headers: opts.headers,
    });
  };

  const expectError = (res: Res, status: number, code: string) => {
    expect(res.statusCode).toBe(status);
    expect(res.json()).toMatchObject({ code });
  };

  it('разрешённый запрос: обработчик получает userId', async () => {
    const res = await call('GET', 'read', { as: userId });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ userId });
  });

  it('порядок: 401 раньше CSRF и RBAC, CSRF (403) раньше RBAC', async () => {
    const evil = { origin: 'https://evil.example' };
    // Без сессии с чужого origin и без права — всё равно 401, а не 403.
    expectError(
      await call('POST', 'list', { headers: evil }),
      401,
      'invalid_session',
    );
    // Битая cookie — тоже 401.
    expectError(
      await call('POST', 'list', { token: 'garbage', headers: evil }),
      401,
      'invalid_session',
    );
    // Личность есть, origin чужой: CSRF раньше RBAC.
    expectError(
      await call('POST', 'list', { as: userId, headers: evil }),
      403,
      'csrf_rejected',
    );
    // Личность есть, origin свой, права нет: 403 permission_denied.
    expectError(
      await call('POST', 'list', { as: userId }),
      403,
      'permission_denied',
    );
    expect((await call('POST', 'change', { as: userId })).statusCode).toBe(201);
  });

  it('заблокированный пользователь → 401, снятая роль → 403 без нового JWT', async () => {
    const token = access(userId);
    await db.query('DELETE FROM user_roles WHERE user_id = $1', [userId]);
    await db.query('UPDATE rbac_policy_state SET version = version + 1');
    expectError(await call('GET', 'read', { token }), 403, 'permission_denied');

    await db.query(`UPDATE users SET status = 'blocked' WHERE id = $1`, [
      userId,
    ]);
    expectError(await call('GET', 'read', { token }), 401, 'invalid_session');
  });

  it('политика недоступна → 503 authorization_unavailable', async () => {
    // Строки версии нет → версию политики прочитать нельзя.
    const [{ version }] = await db.query(
      'SELECT version FROM rbac_policy_state',
    );
    await db.query('DELETE FROM rbac_policy_state');
    try {
      expectError(
        await call('GET', 'read', { as: userId }),
        503,
        'authorization_unavailable',
      );
    } finally {
      await db.query(
        'INSERT INTO rbac_policy_state (id, version) VALUES (1, $1)',
        [Number(version) + 1],
      );
    }
  });

  it('@Public: битая cookie не мешает, сессия не нужна', async () => {
    expect((await call('GET', 'open', { token: 'garbage' })).statusCode).toBe(
      200,
    );
    expect((await call('GET', 'open')).statusCode).toBe(200);
  });

  it('маршрут без декларации: 503 даже для admin, readiness down', async () => {
    const res = await call('GET', 'forgotten', { as: adminId });
    expectError(res, 503, 'authorization_unavailable');
    expect(res.json()).not.toHaveProperty('leaked');

    expect(app.get(RouteAccessInspector).violations).toEqual([
      { operation: 'ProbeController.forgotten', problem: 'missing' },
    ]);
    const ready = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(ready.statusCode).toBe(503);
    expect(ready.json()).toMatchObject({ checks: { 'route-access': 'down' } });
  });

  it('квитанция: с заголовком — без сессии; без заголовка — обычная цепочка', async () => {
    const receipt = { 'deletion-receipt': 'a'.repeat(32) };
    expect((await call('GET', 'status', { headers: receipt })).json()).toEqual({
      via: 'receipt',
    });
    expectError(await call('GET', 'status'), 401, 'invalid_session');
    expectError(
      await call('GET', 'status', { as: userId }),
      403,
      'permission_denied',
    );
    expect((await call('GET', 'status', { as: adminId })).json()).toEqual({
      via: 'session',
    });
  });

  it('ownership: без права 403 для любого id; с правом 404 / 403 / 200', async () => {
    docs.set('own', userId).set('foreign', adminId);
    // Права users@update нет → 403 и для существующего, и для вымышленного id.
    await db.query('DELETE FROM user_roles WHERE user_id = $1', [userId]);
    await db.query('UPDATE rbac_policy_state SET version = version + 1');
    for (const id of ['foreign', 'missing']) {
      expectError(
        await call('GET', `docs/${id}`, { as: userId }),
        403,
        'permission_denied',
      );
    }
    // Возвращаем роль user (у неё есть users@update).
    await db.query(
      `INSERT INTO user_roles (user_id, role_id)
       SELECT $1, id FROM roles WHERE name = 'user' ON CONFLICT DO NOTHING`,
      [userId],
    );
    await db.query('UPDATE rbac_policy_state SET version = version + 1');
    // Допущен к поиску → для отсутствующего ресурса честный 404.
    expect((await call('GET', 'docs/missing', { as: userId })).statusCode).toBe(
      404,
    );
    expectError(
      await call('GET', 'docs/foreign', { as: userId }),
      403,
      'ownership_denied',
    );
    expect((await call('GET', 'docs/own', { as: userId })).statusCode).toBe(
      200,
    );
  });
});
