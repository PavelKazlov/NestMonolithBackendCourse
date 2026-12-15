import {
  Check,
  Column,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
} from 'typeorm';

import {
  RBAC_NAME_MAX_LENGTH,
  RBAC_NAME_SQL_CHECK,
} from '@/modules/rbac/rbac.constants';
import { Permission } from './permission.entity';

export const PERMISSION_ACTIONS_NAME_UNIQUE =
  'UQ_permission_actions_permission_name';

/**
 * Таблица `permission_actions` — допустимые действия разрешения:
 * `users` → `read`, `update`, `delete`, `list`, ...
 *
 * У действия свой `id`, а не составной ключ `(permission_id, name)`:
 * на него ссылается `grant_actions`. При переименовании разрешения ссылки
 * не меняются, а при замене набора действий (PUT) неизменённые действия
 * сохраняют id, и назначения на них остаются целыми.
 */
@Entity('permission_actions')
// Пара «разрешение + имя действия» уникальна: у `users` не может быть двух
// `read`. Индекс начинается с `permission_id`, поэтому он же обслуживает
// поиск действий разрешения и внешний ключ (отдельный индекс не нужен).
@Index(PERMISSION_ACTIONS_NAME_UNIQUE, ['permissionId', 'name'], {
  unique: true,
})
@Check('CHK_permission_actions_name', RBAC_NAME_SQL_CHECK('name'))
export class PermissionAction {
  @PrimaryColumn('uuid', { primaryKeyConstraintName: 'PK_permission_actions' })
  id!: string;

  @Column({ name: 'permission_id', type: 'uuid' })
  permissionId!: string;

  /**
   * ON DELETE CASCADE: действие — часть разрешения и без него смысла не имеет.
   * Удалить разрешение можно только без назначений (проверяет сервис), так
   * что каскад не снимет ничьих прав.
   */
  @ManyToOne(() => Permission, (permission) => permission.actions, {
    onDelete: 'CASCADE',
  })
  @JoinColumn({
    name: 'permission_id',
    foreignKeyConstraintName: 'FK_permission_actions_permission_id',
  })
  permission?: Permission;

  @Column({ type: 'varchar', length: RBAC_NAME_MAX_LENGTH })
  name!: string;
}
