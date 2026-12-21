import { Authorize, Public, Receipt, resolveRouteAccess } from './route-access';

/**
 * Разбор деклараций — чистая функция, её удобно проверить без Nest.
 * Поведение guard'а (порядок 401 → CSRF → 403, 503) проверяет e2e.
 */
describe('resolveRouteAccess', () => {
  @Authorize('rbac', 'manage')
  class ClassLevel {
    inherited() {}
    @Authorize('users', 'read')
    conflicting() {}
  }

  class Methods {
    @Public()
    open() {}
    @Authorize('users', 'read')
    guarded() {}
    @Receipt('Deletion-Receipt')
    @Authorize('users', 'delete')
    receipt() {}
    @Public()
    @Authorize('users', 'read')
    ambiguous() {}
    forgotten() {}
  }

  const of = (cls: { prototype: object }, name: string) =>
    resolveRouteAccess(
      (cls.prototype as Record<string, () => void>)[name],
      cls as unknown as () => void,
    );

  it.each([
    [Methods, 'open', { ok: true, access: { kind: 'public' } }],
    [
      Methods,
      'guarded',
      {
        ok: true,
        access: {
          kind: 'protected',
          requirement: { permission: 'users', action: 'read' },
        },
      },
    ],
    [
      Methods,
      'receipt',
      {
        ok: true,
        access: {
          kind: 'receipt',
          header: 'deletion-receipt',
          requirement: { permission: 'users', action: 'delete' },
        },
      },
    ],
    [Methods, 'ambiguous', { ok: false, problem: 'public_with_requirement' }],
    [Methods, 'forgotten', { ok: false, problem: 'missing' }],
    [ClassLevel, 'inherited', { ok: true, access: expect.anything() }],
    [
      ClassLevel,
      'conflicting',
      { ok: false, problem: 'conflicting_requirements' },
    ],
  ])('%p.%s', (cls, name, expected) => {
    expect(of(cls, name)).toEqual(expected);
  });

  it('@Authorize с ненормализованным именем падает при объявлении', () => {
    expect(() => Authorize('Users', 'read')).toThrow(
      'is not a normalized RBAC name',
    );
  });
});
