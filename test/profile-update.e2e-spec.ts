import { NestFastifyApplication } from '@nestjs/platform-fastify';
import jwt from 'jsonwebtoken';
import { randomUUID } from 'node:crypto';
import { mkdir, readdir, readFile, rm } from 'node:fs/promises';
import { resolve } from 'node:path';
import sharp from 'sharp';
import { DataSource } from 'typeorm';

import { MailSender } from '@/core/mail/mail-sender';
import { StorageCleanupService } from '@/modules/profile/photo/storage-cleanup.service';
import { RbacBootstrap } from '@/modules/rbac/rbac-bootstrap';
import { codeFrom, createUser, FakeMailSender } from './utils/auth-helpers';
import { createTestApp } from './utils/create-test-app';

type Res = Awaited<ReturnType<NestFastifyApplication['inject']>>;

/** Каталог фото из `.env.test` (локальный драйвер, PHOTO_STORAGE_DIR). */
const PHOTO_DIR = resolve(process.env.PHOTO_STORAGE_DIR!);

/**
 * Задание 1.5 — изменение данных пользователя. Минимальный набор по сути:
 * - PATCH: whitelist, строгий JSON, Self против `update_any`, права до поиска;
 * - защита последнего активного `rbac@manage` при блокировке;
 * - смена email письмом: гонка за один адрес, лимит неверных OTP;
 * - фото: замена с перекодированием в WebP, удаление старого объекта
 *   через очередь очистки, подмена типа файла.
 */
describe('Изменение данных пользователя 1.5 (e2e)', () => {
  let app: NestFastifyApplication;
  let db: DataSource;
  const mail = new FakeMailSender();
  let adminId: string; // admin: users@update + users@update_any + rbac@manage
  let userId: string; // user: users@update (только свой профиль)

  beforeAll(async () => {
    app = await createTestApp((builder) =>
      builder.overrideProvider(MailSender).useValue(mail),
    );
    db = app.get(DataSource);
  });

  afterAll(async () => {
    await app.close();
    await rm(PHOTO_DIR, { recursive: true, force: true });
  });

  beforeEach(async () => {
    mail.sent = [];
    await rm(PHOTO_DIR, { recursive: true, force: true });
    await mkdir(PHOTO_DIR, { recursive: true });
    await db.query('TRUNCATE users, storage_cleanup_jobs CASCADE');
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

  /** JSON-запрос; строка уходит как есть — так проверяется дубль ключа. */
  const send = (
    method: 'PATCH' | 'POST',
    url: string,
    as: string,
    body: object | string,
  ): Promise<Res> =>
    app.inject({
      method,
      url,
      cookies: { access_token: access(as) },
      headers: { 'content-type': 'application/json' },
      payload: typeof body === 'string' ? body : JSON.stringify(body),
    });

  /** multipart/form-data с единственной частью `file`. */
  const putPhoto = (id: string, as: string, bytes: Buffer, mime: string) => {
    const boundary = `----b${randomUUID()}`;
    const payload = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="p"\r\n` +
          `Content-Type: ${mime}\r\n\r\n`,
      ),
      bytes,
      Buffer.from(`\r\n--${boundary}--\r\n`),
    ]);
    return app.inject({
      method: 'PUT',
      url: `/users/${id}/photo`,
      cookies: { access_token: access(as) },
      headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      payload,
    });
  };

  const expectError = (res: Res, status: number, code: string) => {
    expect(res.statusCode).toBe(status);
    expect(res.json()).toMatchObject({ code });
  };

  const png = (side: number) =>
    sharp({
      create: {
        width: side,
        height: side,
        channels: 3,
        background: { r: 200, g: 40, b: 40 },
      },
    })
      .png()
      .toBuffer();

  describe('PATCH /users/{id}', () => {
    it('Self меняет displayName (trim); лишнее поле и дубль ключа → 400', async () => {
      const res = await send('PATCH', `/users/${userId}`, userId, {
        displayName: '  Anna  ',
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({ id: userId, displayName: 'Anna' });

      expect(
        (
          await send('PATCH', `/users/${userId}`, userId, {
            displayName: 'X',
            role: 'admin',
          })
        ).statusCode,
      ).toBe(400);
      expectError(
        await send(
          'PATCH',
          `/users/${userId}`,
          userId,
          '{"displayName":"A","displayName":"B"}',
        ),
        400,
        'invalid_json',
      );
    });

    it('Self без users@update_any: email/status себе и любой чужой id → 403 до поиска', async () => {
      for (const body of [{ email: 'x@example.com' }, { status: 'blocked' }]) {
        expectError(
          await send('PATCH', `/users/${userId}`, userId, body),
          403,
          'permission_denied',
        );
      }
      for (const id of [adminId, randomUUID()]) {
        expectError(
          await send('PATCH', `/users/${id}`, userId, { displayName: 'X' }),
          403,
          'permission_denied',
        );
      }
    });

    it('админ меняет чужой email и блокирует; занятый email → 409', async () => {
      const res = await send('PATCH', `/users/${userId}`, adminId, {
        email: 'New@Example.com',
        status: 'blocked',
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({
        email: 'new@example.com',
        status: 'blocked',
      });

      expectError(
        await send('PATCH', `/users/${userId}`, adminId, {
          email: 'admin@example.com',
        }),
        409,
        'email_taken',
      );
      expectError(
        await send('PATCH', `/users/${randomUUID()}`, adminId, {
          displayName: 'X',
        }),
        404,
        'user_not_found',
      );
    });

    it('блокировка последнего активного rbac@manage → 409, статус не изменился', async () => {
      expectError(
        await send('PATCH', `/users/${adminId}`, adminId, {
          status: 'blocked',
        }),
        409,
        'last_rbac_manager',
      );
      const [row] = await db.query<{ status: string }[]>(
        'SELECT status FROM users WHERE id = $1',
        [adminId],
      );
      expect(row.status).toBe('active');
    });
  });

  describe('смена email письмом', () => {
    const start = (id: string, newEmail: string) =>
      send('POST', `/users/${id}/email-change`, id, { newEmail });
    const confirm = (id: string, challengeId: string, code: string) =>
      send('POST', `/users/${id}/email-change/confirm`, id, {
        challengeId,
        code,
      });

    it('гонка за один адрес: второй confirm → 409, challenge погашен email_conflict', async () => {
      const a = await start(userId, 'shared@example.com');
      const codeA = codeFrom(mail.last());
      const b = await start(adminId, 'shared@example.com');
      const codeB = codeFrom(mail.last());
      expect(a.statusCode).toBe(202);
      expect(b.statusCode).toBe(202);
      expect(mail.last().to).toBe('shared@example.com');

      const ok = await confirm(userId, a.json().challengeId, codeA);
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toMatchObject({ email: 'shared@example.com' });

      const lost = await confirm(adminId, b.json().challengeId, codeB);
      expectError(lost, 409, 'email_taken');
      const [row] = await db.query<{ consumed_reason: string }[]>(
        'SELECT consumed_reason FROM email_change_challenges WHERE id = $1',
        [b.json().challengeId],
      );
      expect(row.consumed_reason).toBe('email_conflict');
    });

    it('пять неверных OTP → 400, дальше 429 даже с верным кодом', async () => {
      const res = await start(userId, 'next@example.com');
      const { challengeId } = res.json<{ challengeId: string }>();
      const code = codeFrom(mail.last());
      const wrong = code === '000000' ? '111111' : '000000';

      for (let i = 0; i < 5; i += 1) {
        expectError(
          await confirm(userId, challengeId, wrong),
          400,
          'confirmation_invalid',
        );
      }
      expectError(
        await confirm(userId, challengeId, code),
        429,
        'attempts_exhausted',
      );
    });

    it('чужой userId → 403', async () => {
      expectError(
        await send('POST', `/users/${userId}/email-change`, adminId, {
          newEmail: 'x@example.com',
        }),
        403,
        'permission_denied',
      );
    });
  });

  describe('фотография', () => {
    it('замена: WebP в хранилище, старый объект удаляет очередь; DELETE → 204', async () => {
      const first = await putPhoto(userId, userId, await png(200), 'image/png');
      expect(first.statusCode).toBe(200);
      expect(first.json().photoUrl).toMatch(/\/users\/.+\/photo$/);
      const [oldKey] = await readdir(PHOTO_DIR);
      const stored = await readFile(resolve(PHOTO_DIR, oldKey));
      expect((await sharp(stored).metadata()).format).toBe('webp');

      const second = await putPhoto(
        userId,
        userId,
        await png(100),
        'image/png',
      );
      expect(second.statusCode).toBe(200);
      // До обработки очереди лежат оба объекта, после — только новый.
      expect(await readdir(PHOTO_DIR)).toHaveLength(2);
      await app.get(StorageCleanupService).processDue();
      const left = await readdir(PHOTO_DIR);
      expect(left).toHaveLength(1);
      expect(left).not.toContain(oldKey);

      const cleared = await app.inject({
        method: 'DELETE',
        url: `/users/${userId}/photo`,
        cookies: { access_token: access(userId) },
      });
      expect(cleared.statusCode).toBe(204);
      await app.get(StorageCleanupService).processDue();
      expect(await readdir(PHOTO_DIR)).toHaveLength(0);
    });

    it('MIME не совпадает с сигнатурой → 415; слишком маленькая картинка → 400', async () => {
      expectError(
        await putPhoto(userId, userId, Buffer.from('<svg/>'), 'image/png'),
        415,
        'unsupported_media_type',
      );
      expectError(
        await putPhoto(userId, userId, await png(10), 'image/png'),
        400,
        'invalid_image',
      );
      expect(await readdir(PHOTO_DIR)).toHaveLength(0);
    });
  });
});
