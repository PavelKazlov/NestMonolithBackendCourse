import { NestFastifyApplication } from '@nestjs/platform-fastify';
import jwt from 'jsonwebtoken';
import { randomUUID } from 'node:crypto';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { DataSource } from 'typeorm';

import { RbacBootstrap } from '@/modules/rbac/rbac-bootstrap';
import { UserStatus } from '@/modules/users/user.entity';
import { createUser } from './utils/auth-helpers';
import { createTestApp } from './utils/create-test-app';

type Res = Awaited<ReturnType<NestFastifyApplication['inject']>>;

/** Каталог фото из `.env.test` (PHOTO_STORAGE_DIR=storage/photos-test). */
const PHOTO_DIR = resolve(process.env.PHOTO_STORAGE_DIR!);
const BASE_URL = process.env.PUBLIC_API_BASE_URL!;
/** «WebP»: для контракта важны байты и заголовки, а не валидность картинки. */
const WEBP = Buffer.from('RIFF\x10\x00\x00\x00WEBPVP8 fake-image', 'latin1');

/**
 * Задание 1.4 — просмотр профиля и фото. Минимальный набор по сути задания:
 * Self / чужой профиль, оба разрешения, порядок «права до поиска», пять
 * статусов цели, защищённая фотография.
 */
describe('Профиль пользователя 1.4 (e2e)', () => {
  let app: NestFastifyApplication;
  let db: DataSource;
  let adminId: string; // роль admin: users@read + users@read_any
  let userId: string; // роль user: только users@read

  beforeAll(async () => {
    app = await createTestApp();
    db = app.get(DataSource);
    await mkdir(PHOTO_DIR, { recursive: true });
  });

  afterAll(async () => {
    await app.close();
    await rm(PHOTO_DIR, { recursive: true, force: true });
  });

  beforeEach(async () => {
    await db.query('TRUNCATE users CASCADE');
    await db.query(
      'TRUNCATE grant_actions, grants, permission_actions, permissions, roles, user_roles',
    );
    await db.query('UPDATE rbac_policy_state SET version = version + 1');
    adminId = await createUser(app, 'admin@example.com');
    userId = await createUser(app, 'user@example.com');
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

  const get = (url: string, as?: string): Promise<Res> =>
    app.inject({
      method: 'GET',
      url,
      cookies: as ? { access_token: access(as) } : {},
    });

  const expectError = (res: Res, status: number, code: string) => {
    expect(res.statusCode).toBe(status);
    expect(res.json()).toMatchObject({ code });
  };

  const setPhoto = (id: string, key: string | null) =>
    db.query('UPDATE users SET photo_key = $2 WHERE id = $1', [id, key]);

  it('свой профиль: 200, ровно семь полей, email полностью', async () => {
    await db.query(`UPDATE users SET display_name = 'Анна' WHERE id = $1`, [
      userId,
    ]);
    const res = await get(`/users/${userId}`, userId);

    expect(res.statusCode).toBe(200);
    const body = res.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual([
      'createdAt',
      'displayName',
      'email',
      'id',
      'photoUrl',
      'status',
      'updatedAt',
    ]);
    expect(body).toMatchObject({
      id: userId,
      email: 'user@example.com',
      displayName: 'Анна',
      photoUrl: null,
      status: 'active',
    });
    expect(body.createdAt).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  });

  it('нет сессии → 401; неверный формат id → 400 (после допуска)', async () => {
    expectError(await get(`/users/${userId}`), 401, 'invalid_session');
    for (const bad of ['a.b', 'x'.repeat(129), '%20']) {
      expectError(await get(`/users/${bad}`, userId), 400, 'invalid_user_id');
    }
  });

  it('без users@read → 403 даже для своего id', async () => {
    await db.query('DELETE FROM user_roles WHERE user_id = $1', [userId]);
    await db.query('UPDATE rbac_policy_state SET version = version + 1');

    expectError(
      await get(`/users/${userId}`, userId),
      403,
      'permission_denied',
    );
  });

  it('без users@read_any: 403 до поиска — одинаково для существующего и вымышленного id', async () => {
    const ids = [
      adminId, // существует
      randomUUID(), // не существует
      'not-a-uuid', // не может существовать
      userId.toUpperCase(), // «свой» id, но без преобразований это чужой
    ];
    for (const id of ids) {
      expectError(await get(`/users/${id}`, userId), 403, 'permission_denied');
      expectError(
        await get(`/users/${id}/photo`, userId),
        403,
        'permission_denied',
      );
    }
  });

  it('с users@read_any: чужой профиль любого из пяти статусов; иначе 404', async () => {
    for (const status of Object.values(UserStatus)) {
      const id = await createUser(app, `${status}@example.com`, status);
      await setPhoto(id, `key_${status}`);

      const res = await get(`/users/${id}`, adminId);

      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({
        id,
        status,
        // deleting / deleted: фото не показываем, даже если ключ ещё в строке.
        photoUrl:
          status === UserStatus.Deleting || status === UserStatus.Deleted
            ? null
            : `${BASE_URL}/users/${id}/photo`,
      });
      expect(res.body).not.toContain(`key_${status}`);
    }
    expectError(
      await get(`/users/${randomUUID()}`, adminId),
      404,
      'user_not_found',
    );
    expectError(await get('/users/not-a-uuid', adminId), 404, 'user_not_found');
  });

  describe('фотография', () => {
    it('есть файл → 200 image/webp с заголовками; ключа нет → 404', async () => {
      const key = `k_${randomUUID()}`;
      await writeFile(resolve(PHOTO_DIR, key), WEBP);
      await setPhoto(userId, key);

      const res = await get(`/users/${userId}/photo`, userId);

      expect(res.statusCode).toBe(200);
      expect(res.headers['content-type']).toBe('image/webp');
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['cache-control']).toBe('private, max-age=300');
      expect(res.rawPayload.equals(WEBP)).toBe(true);
      // Чужое фото — с users@read_any.
      expect((await get(`/users/${userId}/photo`, adminId)).statusCode).toBe(
        200,
      );

      await setPhoto(userId, null);
      expectError(
        await get(`/users/${userId}/photo`, userId),
        404,
        'photo_not_found',
      );
    });

    it('deleting → 404 без хранилища; ключ без объекта → 503', async () => {
      const key = `k_${randomUUID()}`;
      await writeFile(resolve(PHOTO_DIR, key), WEBP);
      await setPhoto(userId, key);
      await db.query(`UPDATE users SET status = 'deleting' WHERE id = $1`, [
        userId,
      ]);
      // Файл на месте, но статус скрывает фото.
      expectError(
        await get(`/users/${userId}/photo`, adminId),
        404,
        'photo_not_found',
      );

      await db.query(`UPDATE users SET status = 'active' WHERE id = $1`, [
        userId,
      ]);
      await setPhoto(userId, `k_missing_${randomUUID()}`);
      const res = await get(`/users/${userId}/photo`, userId);
      expectError(res, 503, 'photo_unavailable');
      expect(res.body).not.toContain('k_missing');
    });
  });
});
