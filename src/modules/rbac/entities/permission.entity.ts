import {
  Check,
  Column,
  CreateDateColumn,
  Entity,
  Index,
  OneToMany,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

import {
  RBAC_DESCRIPTION_MAX_LENGTH,
  RBAC_NAME_MAX_LENGTH,
  RBAC_NAME_SQL_CHECK,
} from '@/modules/rbac/rbac.constants';
import { PermissionAction } from './permission-action.entity';

export const PERMISSIONS_NAME_UNIQUE = 'UQ_permissions_name';

/**
 * Таблица `permissions` — защищаемый ресурс (`users`, `rbac`). Что именно
 * можно делать с ресурсом, описывают строки `permission_actions`.
 *
 * Почему действия — отдельная таблица, а не массив `text[]` или JSON
 * в этой строке (1NF): по отдельным строкам работают внешние ключи. Строка
 * `grant_actions` ссылается на конкретное действие, и БД не даст удалить
 * действие, пока оно входит в назначение. С массивом такую проверку
 * пришлось бы писать вручную и надеяться, что её никто не обойдёт.
 */
@Entity('permissions')
@Index(PERMISSIONS_NAME_UNIQUE, ['name'], { unique: true })
@Check('CHK_permissions_name', RBAC_NAME_SQL_CHECK('name'))
export class Permission {
  @PrimaryColumn('uuid', { primaryKeyConstraintName: 'PK_permissions' })
  id!: string;

  @Column({ type: 'varchar', length: RBAC_NAME_MAX_LENGTH })
  name!: string;

  @Column({
    type: 'varchar',
    length: RBAC_DESCRIPTION_MAX_LENGTH,
    nullable: true,
  })
  description!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;

  /** Обратная сторона связи: TypeORM подгружает действия через `relations`. */
  @OneToMany(() => PermissionAction, (action) => action.permission)
  actions?: PermissionAction[];
}
