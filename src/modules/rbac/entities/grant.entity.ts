import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

import { Permission } from './permission.entity';
import { Role } from './role.entity';

export const GRANTS_ROLE_PERMISSION_UNIQUE = 'UQ_grants_role_permission';

/**
 * Таблица `grants` — назначение: права одной роли на одно разрешение.
 *
 * Два вида назначения (спека 1.1, раздел 1.3.4):
 * - `all_actions = true` — все текущие И будущие действия разрешения.
 *   Строк в `grant_actions` у такого назначения нет;
 * - `all_actions = false` — только действия, перечисленные в `grant_actions`
 *   (хотя бы одно).
 *
 * Зачем отдельный флаг, если «нет строк в grant_actions» уже могло бы
 * означать «все действия»? Спека: чтобы «отсутствие строк не смешивалось
 * с незавершённой записью». Без флага назначение, у которого вставка действий
 * упала на полпути, молча превратилось бы в «разрешено всё».
 *
 * Правило «флаг и строки не противоречат друг другу» охватывает две таблицы,
 * поэтому CHECK его не выразит. Его соблюдает сервис назначений, а снимок
 * политики проверяет при каждой загрузке (см. policy-snapshot.ts).
 */
@Entity('grants')
// Одна пара «роль + разрешение» — одно назначение. Индекс начинается
// с `role_id`, поэтому покрывает и поиск назначений роли, и FK на роль.
@Index(GRANTS_ROLE_PERMISSION_UNIQUE, ['roleId', 'permissionId'], {
  unique: true,
})
// Для FK на разрешение и проверки «разрешение используется» при удалении.
@Index('IDX_grants_permission_id', ['permissionId'])
export class Grant {
  @PrimaryColumn('uuid', { primaryKeyConstraintName: 'PK_grants' })
  id!: string;

  @Column({ name: 'role_id', type: 'uuid' })
  roleId!: string;

  /**
   * ON DELETE RESTRICT, а не CASCADE. Спека («Типичные сбои»): каскад
   * незаметно снимал бы права при удалении роли. Сервис сначала сам проверит,
   * что роль не используется, и вернёт понятный 409; RESTRICT — страховка
   * на случай, если проверку кто-то обойдёт.
   */
  @ManyToOne(() => Role, { onDelete: 'RESTRICT' })
  @JoinColumn({
    name: 'role_id',
    foreignKeyConstraintName: 'FK_grants_role_id',
  })
  role?: Role;

  @Column({ name: 'permission_id', type: 'uuid' })
  permissionId!: string;

  @ManyToOne(() => Permission, { onDelete: 'RESTRICT' })
  @JoinColumn({
    name: 'permission_id',
    foreignKeyConstraintName: 'FK_grants_permission_id',
  })
  permission?: Permission;

  @Column({ name: 'all_actions', type: 'boolean' })
  allActions!: boolean;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
