import { Entity, Index, JoinColumn, ManyToOne, PrimaryColumn } from 'typeorm';

import { User } from '@/modules/users/user.entity';
import { Role } from './role.entity';

/**
 * Таблица `user_roles` — какие роли назначены пользователю.
 *
 * Первичный ключ `(user_id, role_id)`:
 * - одна и та же роль не назначится дважды;
 * - индекс ключа начинается с `user_id` и покрывает главный запрос RBAC
 *   «роли пользователя» на каждом защищённом запросе (спека 1.6: «индексы
 *   покрывают роли пользователя»).
 *
 * Прямых назначений «пользователь → разрешение» нет и не будет: любое право
 * проходит через роль, иначе аудит ролей не показывал бы фактический доступ.
 */
@Entity('user_roles')
// Обратный индекс: «есть ли у роли пользователи» (удаление роли → 409)
// и внешний ключ на `roles` (RESTRICT проверяет его при DELETE роли).
@Index('IDX_user_roles_role_id', ['roleId'])
export class UserRole {
  @PrimaryColumn({
    name: 'user_id',
    type: 'uuid',
    primaryKeyConstraintName: 'PK_user_roles',
  })
  userId!: string;

  @PrimaryColumn({
    name: 'role_id',
    type: 'uuid',
    primaryKeyConstraintName: 'PK_user_roles',
  })
  roleId!: string;

  /**
   * CASCADE со стороны пользователя: строка пользователя исчезла — его
   * назначения бессмысленны. Удаление пользователя появится в задании 1.6.
   */
  @ManyToOne(() => User, { onDelete: 'CASCADE' })
  @JoinColumn({
    name: 'user_id',
    foreignKeyConstraintName: 'FK_user_roles_user_id',
  })
  user?: User;

  /**
   * RESTRICT со стороны роли: удаление роли не должно молча снимать её со
   * всех пользователей (спека, «Типичные сбои»). Сначала роль снимают через
   * `PUT /admin/rbac/users/{id}/roles`, потом удаляют.
   */
  @ManyToOne(() => Role, { onDelete: 'RESTRICT' })
  @JoinColumn({
    name: 'role_id',
    foreignKeyConstraintName: 'FK_user_roles_role_id',
  })
  role?: Role;
}
