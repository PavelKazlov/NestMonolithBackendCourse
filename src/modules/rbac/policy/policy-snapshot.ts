import { RBAC_NAME_PATTERN } from '@/modules/rbac/rbac.constants';

/**
 * Правило одного назначения для пары «роль + разрешение»:
 * - `allActions: true` — все действия разрешения, существующие сейчас
 *   (и те, что добавят позже: снимок перестроится при следующей версии);
 * - `allActions: false` — только перечисленные действия.
 */
export type GrantRule =
  | { readonly allActions: true }
  | { readonly allActions: false; readonly actions: ReadonlySet<string> };

/**
 * Снимок политики RBAC в памяти процесса.
 *
 * Это «уже соединённые» данные из пяти таблиц (roles, permissions,
 * permission_actions, grants, grant_actions), разложенные по Map для
 * проверки за O(число ролей пользователя). Источником истины снимок
 * не является: его всегда можно выбросить и построить заново из БД.
 *
 * Чего в снимке НЕТ: связей «пользователь → роли» (`user_roles`). Их число
 * растёт с числом пользователей, а снимок держит каждый процесс целиком.
 * Роли пользователя читаются из БД на каждом запросе одним запросом вместе
 * с версией политики (см. RbacService).
 *
 * Объект неизменяемый (`Readonly*`). Перезагрузка строит НОВЫЙ снимок и
 * подменяет ссылку одним присваиванием. Запрос, который уже начал проверку
 * со старым снимком, доработает с ним; частично обновлённого снимка не
 * бывает (спека 1.3.6: «заменить старый только после полной успешной
 * загрузки»).
 */
export interface PolicySnapshot {
  readonly version: number;
  /** Имя разрешения → допустимые действия. */
  readonly actions: ReadonlyMap<string, ReadonlySet<string>>;
  /** id роли → (имя разрешения → правило назначения). */
  readonly grants: ReadonlyMap<string, ReadonlyMap<string, GrantRule>>;
}

/** Строки таблиц, из которых строится снимок (ровно то, что читает загрузчик). */
export interface PolicyRows {
  version: number;
  roles: { id: string }[];
  permissions: { id: string; name: string }[];
  permissionActions: { id: string; permissionId: string; name: string }[];
  grants: {
    id: string;
    roleId: string;
    permissionId: string;
    allActions: boolean;
  }[];
  grantActions: { grantId: string; permissionActionId: string }[];
}

/**
 * Данные в БД нарушают правила RBAC, и строить по ним решения нельзя.
 * Сообщение — для лога: в нём только id и имена, без пользовательских данных.
 */
export class PolicyIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PolicyIntegrityError';
  }
}

/**
 * Строит снимок из строк таблиц и попутно проверяет связи
 * (спека 1.3.1, шаг 3: «полностью загрузить новый снимок, проверить связи
 * и атомарно заменить текущий»).
 *
 * Часть проверок дублирует внешние ключи БД — это нормально: снимок
 * не должен доверять тому, что «БД не позволила бы». А часть БД выразить
 * не может, и тут проверка единственная:
 * - действие из `grant_actions` принадлежит разрешению своего назначения;
 * - у назначения «все действия» нет строк `grant_actions`, а у ограниченного
 *   есть хотя бы одна.
 *
 * Любое нарушение — исключение, а не «пропустить плохую строку». Пропуск
 * мог бы как отнять права (назначение без действий), так и дать лишние
 * (строка, которую мы неверно поняли). Исключение превращается в 503
 * для защищённых операций: лучше временно отказать всем, чем решать
 * по испорченным правилам.
 */
export function buildPolicySnapshot(rows: PolicyRows): PolicySnapshot {
  const roleIds = new Set(rows.roles.map((role) => role.id));

  const permissionNames = new Map<string, string>(); // id → имя
  const actions = new Map<string, Set<string>>(); // имя → действия
  for (const permission of rows.permissions) {
    assertName(permission.name, `permission ${permission.id}`);
    permissionNames.set(permission.id, permission.name);
    actions.set(permission.name, new Set());
  }

  const actionById = new Map<string, { permissionId: string; name: string }>();
  for (const action of rows.permissionActions) {
    const permissionName = permissionNames.get(action.permissionId);
    if (permissionName === undefined) {
      throw new PolicyIntegrityError(
        `action ${action.id} references missing permission ${action.permissionId}`,
      );
    }
    assertName(action.name, `action ${action.id}`);
    actions.get(permissionName)!.add(action.name);
    actionById.set(action.id, action);
  }

  // Действия ограниченных назначений, сгруппированные по назначению.
  const grantActionNames = new Map<string, Set<string>>();
  const grantById = new Map(rows.grants.map((grant) => [grant.id, grant]));
  for (const row of rows.grantActions) {
    const grant = grantById.get(row.grantId);
    const action = actionById.get(row.permissionActionId);
    if (!grant || !action) {
      throw new PolicyIntegrityError(
        `grant action ${row.grantId}/${row.permissionActionId} has a dangling reference`,
      );
    }
    if (action.permissionId !== grant.permissionId) {
      throw new PolicyIntegrityError(
        `grant ${grant.id} selects action ${row.permissionActionId} of another permission`,
      );
    }
    let names = grantActionNames.get(grant.id);
    if (!names) {
      names = new Set<string>();
      grantActionNames.set(grant.id, names);
    }
    names.add(action.name);
  }

  const grants = new Map<string, Map<string, GrantRule>>();
  for (const grant of rows.grants) {
    const permissionName = permissionNames.get(grant.permissionId);
    if (!roleIds.has(grant.roleId) || permissionName === undefined) {
      throw new PolicyIntegrityError(
        `grant ${grant.id} references a missing role or permission`,
      );
    }
    const selected = grantActionNames.get(grant.id);
    if (grant.allActions && selected) {
      throw new PolicyIntegrityError(
        `grant ${grant.id} has all_actions and an explicit action list`,
      );
    }
    if (!grant.allActions && !selected) {
      throw new PolicyIntegrityError(
        `grant ${grant.id} is limited but has no actions`,
      );
    }
    let byPermission = grants.get(grant.roleId);
    if (!byPermission) {
      byPermission = new Map<string, GrantRule>();
      grants.set(grant.roleId, byPermission);
    }
    byPermission.set(
      permissionName,
      grant.allActions
        ? { allActions: true }
        : { allActions: false, actions: selected! },
    );
  }

  return { version: rows.version, actions, grants };
}

/**
 * Решение RBAC (спека 1.3.1, шаги 4–7): разрешено, если ХОТЯ БЫ ОДНА роль
 * пользователя имеет назначение на `permission`, которое охватывает все
 * действия или содержит `action`.
 *
 * Свойства, которые важны и проверяются тестами:
 * - объединение, а не пересечение: достаточно одной подходящей роли;
 * - запрет по умолчанию: нет ролей, нет назначения, неизвестное разрешение
 *   или действие — `false`. Ни одна ветка не возвращает `true` «на всякий
 *   случай»;
 * - «все действия» означает все СУЩЕСТВУЮЩИЕ действия разрешения.
 *   Запрос `users@nonexistent` не пройдёт даже у `admin`: действие, которого
 *   нет в политике, — это опечатка в обработчике, а не повод открыть доступ;
 * - роли, которых нет в снимке (удалены между чтением ролей и снимка),
 *   просто ничего не дают.
 */
export function isAllowed(
  snapshot: PolicySnapshot,
  roleIds: readonly string[],
  permission: string,
  action: string,
): boolean {
  if (!snapshot.actions.get(permission)?.has(action)) return false;

  return roleIds.some((roleId) => {
    const rule = snapshot.grants.get(roleId)?.get(permission);
    if (!rule) return false;
    return rule.allActions || rule.actions.has(action);
  });
}

function assertName(name: string, what: string): void {
  if (!RBAC_NAME_PATTERN.test(name)) {
    throw new PolicyIntegrityError(`${what} has a non-normalized name`);
  }
}
