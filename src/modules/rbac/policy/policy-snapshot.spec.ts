import {
  buildPolicySnapshot,
  isAllowed,
  PolicyIntegrityError,
  PolicyRows,
} from './policy-snapshot';

/**
 * Политика из примера спеки 1.1 («Пример»): `user` даёт users@read/update/
 * delete, `admin` — все действия `users`. Плюс `viewer` с одним `list`
 * для проверки объединения ролей.
 */
function rows(overrides: Partial<PolicyRows> = {}): PolicyRows {
  return {
    version: 3,
    roles: [{ id: 'r-user' }, { id: 'r-admin' }, { id: 'r-viewer' }],
    permissions: [{ id: 'p-users', name: 'users' }],
    permissionActions: ['read', 'update', 'delete', 'list', 'delete_any'].map(
      (name) => ({ id: `a-${name}`, permissionId: 'p-users', name }),
    ),
    grants: [
      {
        id: 'g-user',
        roleId: 'r-user',
        permissionId: 'p-users',
        allActions: false,
      },
      {
        id: 'g-admin',
        roleId: 'r-admin',
        permissionId: 'p-users',
        allActions: true,
      },
      {
        id: 'g-viewer',
        roleId: 'r-viewer',
        permissionId: 'p-users',
        allActions: false,
      },
    ],
    grantActions: [
      { grantId: 'g-user', permissionActionId: 'a-read' },
      { grantId: 'g-user', permissionActionId: 'a-update' },
      { grantId: 'g-user', permissionActionId: 'a-delete' },
      { grantId: 'g-viewer', permissionActionId: 'a-list' },
    ],
    ...overrides,
  };
}

describe('isAllowed — решение RBAC', () => {
  const snapshot = buildPolicySnapshot(rows());

  it('четыре решения из примера спеки: true, false, true, true', () => {
    expect(isAllowed(snapshot, ['r-user'], 'users', 'read')).toBe(true);
    expect(isAllowed(snapshot, ['r-user'], 'users', 'list')).toBe(false);
    expect(isAllowed(snapshot, ['r-user', 'r-admin'], 'users', 'list')).toBe(
      true,
    );
    expect(isAllowed(snapshot, ['r-admin'], 'users', 'delete_any')).toBe(true);
  });

  it('объединение ролей, а не пересечение: право второй роли действует', () => {
    expect(isAllowed(snapshot, ['r-user', 'r-viewer'], 'users', 'list')).toBe(
      true,
    );
    expect(isAllowed(snapshot, ['r-viewer', 'r-user'], 'users', 'read')).toBe(
      true,
    );
  });

  it('запрет по умолчанию: нет ролей, неизвестная роль, нет назначения', () => {
    expect(isAllowed(snapshot, [], 'users', 'read')).toBe(false);
    expect(isAllowed(snapshot, ['r-ghost'], 'users', 'read')).toBe(false);
    expect(isAllowed(snapshot, ['r-user'], 'files', 'read')).toBe(false);
  });

  it('«все действия» — только существующие: users@nonexistent закрыт даже admin', () => {
    expect(isAllowed(snapshot, ['r-admin'], 'users', 'nonexistent')).toBe(
      false,
    );
  });

  it('«все действия» включают действие, добавленное позже; явный список — нет', () => {
    const extended = buildPolicySnapshot(
      rows({
        permissionActions: [
          ...rows().permissionActions,
          { id: 'a-export', permissionId: 'p-users', name: 'export' },
        ],
      }),
    );
    expect(isAllowed(extended, ['r-admin'], 'users', 'export')).toBe(true);
    expect(isAllowed(extended, ['r-user'], 'users', 'export')).toBe(false);
  });
});

describe('buildPolicySnapshot — проверка связей', () => {
  it('сохраняет версию', () => {
    expect(buildPolicySnapshot(rows()).version).toBe(3);
  });

  it('пустая политика — валидна и всё запрещает', () => {
    const empty = buildPolicySnapshot({
      version: 0,
      roles: [],
      permissions: [],
      permissionActions: [],
      grants: [],
      grantActions: [],
    });
    expect(isAllowed(empty, ['any'], 'users', 'read')).toBe(false);
  });

  const broken: [string, Partial<PolicyRows>][] = [
    [
      'действие ссылается на несуществующее разрешение',
      {
        permissionActions: [
          { id: 'a-x', permissionId: 'p-ghost', name: 'read' },
        ],
        grants: [],
        grantActions: [],
      },
    ],
    [
      'назначение на несуществующую роль',
      {
        grants: [
          {
            id: 'g',
            roleId: 'r-ghost',
            permissionId: 'p-users',
            allActions: true,
          },
        ],
        grantActions: [],
      },
    ],
    [
      'grant_actions указывает на несуществующее назначение',
      {
        grantActions: [
          ...rows().grantActions,
          { grantId: 'g-ghost', permissionActionId: 'a-read' },
        ],
      },
    ],
    [
      '«все действия» и явный список одновременно',
      {
        grantActions: [
          ...rows().grantActions,
          { grantId: 'g-admin', permissionActionId: 'a-read' },
        ],
      },
    ],
    [
      'ограниченное назначение без действий',
      {
        grantActions: rows().grantActions.filter(
          (row) => row.grantId !== 'g-viewer',
        ),
      },
    ],
    [
      'действие чужого разрешения в назначении',
      {
        permissions: [
          { id: 'p-users', name: 'users' },
          { id: 'p-rbac', name: 'rbac' },
        ],
        permissionActions: [
          ...rows().permissionActions,
          { id: 'a-manage', permissionId: 'p-rbac', name: 'manage' },
        ],
        grantActions: [
          ...rows().grantActions,
          { grantId: 'g-user', permissionActionId: 'a-manage' },
        ],
      },
    ],
    [
      'ненормализованное имя разрешения',
      { permissions: [{ id: 'p-users', name: 'Users' }] },
    ],
    [
      'ненормализованное имя действия',
      {
        permissionActions: [
          ...rows().permissionActions,
          { id: 'a-bad', permissionId: 'p-users', name: 'read any' },
        ],
      },
    ],
  ];

  it.each(broken)('%s → PolicyIntegrityError', (_name, override) => {
    expect(() => buildPolicySnapshot(rows(override))).toThrow(
      PolicyIntegrityError,
    );
  });
});
