import {
  BadRequestException,
  CallHandler,
  ExecutionContext,
} from '@nestjs/common';
import { plainToInstance } from 'class-transformer';
import { validate } from 'class-validator';
import { lastValueFrom, of, throwError } from 'rxjs';

import { AuditLogger } from '@/core/audit/audit-logger';
import { AppException } from '@/core/errors/app.exception';
import {
  GrantBodyDto,
  normalizeDescription,
  normalizeName,
  PermissionBodyDto,
  RoleBodyDto,
  UserRolesBodyDto,
} from './dto/rbac-admin.dto';
import { RbacAdminAuditInterceptor } from './rbac-admin-audit.interceptor';

/** Как ValidationPipe: plain → класс (Transform), затем validate. */
async function check<T extends object>(cls: new () => T, plain: object) {
  const instance = plainToInstance(cls, plain);
  const errors = await validate(instance, {
    whitelist: true,
    forbidNonWhitelisted: true,
  });
  return { instance, errors: errors.map((e) => e.property) };
}

const ID1 = '11111111-1111-4111-8111-111111111111';
const ID2 = '22222222-2222-4222-8222-222222222222';

describe('нормализация', () => {
  it('имя: обрезка и нижний регистр; не-строка как есть', () => {
    expect(normalizeName('  Support ')).toBe('support');
    expect(normalizeName(5)).toBe(5);
  });

  it('описание: обрезка, пустое → null', () => {
    expect(normalizeDescription('  текст ')).toBe('текст');
    expect(normalizeDescription('   ')).toBeNull();
    expect(normalizeDescription(undefined)).toBeUndefined();
  });
});

describe('RoleBodyDto', () => {
  it('валидное имя после нормализации', async () => {
    const { instance, errors } = await check(RoleBodyDto, {
      name: ' Support.L2 ',
      description: '',
    });
    expect(errors).toEqual([]);
    expect(instance).toMatchObject({ name: 'support.l2', description: null });
  });

  it.each(['', '1abc', 'ad min', 'a'.repeat(65), 'роль', 5])(
    'имя %p → ошибка',
    async (name) => {
      expect((await check(RoleBodyDto, { name })).errors).toContain('name');
    },
  );

  it('64 символа — можно, описание длиннее 500 — нельзя', async () => {
    expect((await check(RoleBodyDto, { name: 'a'.repeat(64) })).errors).toEqual(
      [],
    );
    expect(
      (await check(RoleBodyDto, { name: 'a', description: 'x'.repeat(501) }))
        .errors,
    ).toContain('description');
  });
});

describe('PermissionBodyDto', () => {
  it('действия нормализуются', async () => {
    const { instance, errors } = await check(PermissionBodyDto, {
      name: 'files',
      actions: [' Read', 'WRITE '],
    });
    expect(errors).toEqual([]);
    expect(instance.actions).toEqual(['read', 'write']);
  });

  it.each([
    ['пустой массив', []],
    ['повтор после нормализации', ['read', ' READ']],
    ['не массив', 'read'],
    ['невалидное действие', ['read any']],
    ['больше 64', Array.from({ length: 65 }, (_, i) => `a${i}`)],
  ])('%s → ошибка actions', async (_name, actions) => {
    expect(
      (await check(PermissionBodyDto, { name: 'files', actions })).errors,
    ).toContain('actions');
  });
});

describe('GrantBodyDto', () => {
  it('actions можно не передавать (все действия)', async () => {
    expect(
      (await check(GrantBodyDto, { roleId: ID1, permissionId: ID2 })).errors,
    ).toEqual([]);
  });

  it('невалидные id и повтор действий → ошибки', async () => {
    const { errors } = await check(GrantBodyDto, {
      roleId: 'x',
      permissionId: ID2,
      actions: ['read', 'read'],
    });
    expect(errors).toEqual(expect.arrayContaining(['roleId', 'actions']));
  });
});

describe('UserRolesBodyDto', () => {
  it('пустой массив допустим', async () => {
    expect((await check(UserRolesBodyDto, { roleIds: [] })).errors).toEqual([]);
  });

  it('повтор uuid в разном регистре — ошибка', async () => {
    expect(
      (await check(UserRolesBodyDto, { roleIds: [ID1, ID1.toUpperCase()] }))
        .errors,
    ).toContain('roleIds');
  });

  it('не uuid — ошибка', async () => {
    expect(
      (await check(UserRolesBodyDto, { roleIds: ['admin'] })).errors,
    ).toContain('roleIds');
  });
});

describe('RbacAdminAuditInterceptor', () => {
  const audit = { warn: jest.fn() };
  const interceptor = new RbacAdminAuditInterceptor(
    audit as unknown as AuditLogger,
  );
  const context = {
    switchToHttp: () => ({
      getRequest: () => ({ auth: { userId: 'admin-1' }, params: { id: ID1 } }),
    }),
    getClass: () => ({ name: 'RolesController' }),
    getHandler: () => ({ name: 'delete' }),
  } as unknown as ExecutionContext;
  const failing = (error: unknown): CallHandler => ({
    handle: () => throwError(() => error),
  });

  beforeEach(() => audit.warn.mockClear());

  it('успех не пишет rbac.admin.rejected', async () => {
    await lastValueFrom(
      interceptor.intercept(context, { handle: () => of('ok') }),
    );
    expect(audit.warn).not.toHaveBeenCalled();
  });

  it.each([
    [new BadRequestException(['bad']), 400, undefined],
    [new AppException(409, 'role_in_use'), 409, 'role_in_use'],
    [Object.assign(new Error('x'), { code: 'ECONNREFUSED' }), 503, undefined],
    [new Error('bug'), 500, undefined],
  ])('ошибка → аудит со статусом %#', async (error, status, code) => {
    await expect(
      lastValueFrom(interceptor.intercept(context, failing(error))),
    ).rejects.toBe(error);
    expect(audit.warn).toHaveBeenCalledWith('rbac.admin.rejected', {
      actorUserId: 'admin-1',
      operation: 'RolesController.delete',
      entityId: ID1,
      status,
      code,
    });
  });
});
