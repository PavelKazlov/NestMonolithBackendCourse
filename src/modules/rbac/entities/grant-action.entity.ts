import { Entity, Index, JoinColumn, ManyToOne, PrimaryColumn } from 'typeorm';

import { Grant } from './grant.entity';
import { PermissionAction } from './permission-action.entity';

/**
 * Таблица `grant_actions` — действия ограниченного назначения
 * (`all_actions = false`). Только два столбца, оба входят в первичный ключ.
 *
 * Почему тут нет `permission_id`, хотя с ним БД могла бы сама проверить
 * «действие принадлежит разрешению назначения» (составным внешним ключом):
 * `permission_id` однозначно следует из `grant_id` (через `grants`). Это
 * зависимость от ЧАСТИ ключа, она нарушает 2NF, а значит, и BCNF, которую
 * требует спека. Поэтому правило проверяет сервис назначений при записи
 * и снимок политики при загрузке.
 */
@Entity('grant_actions')
// Обратный индекс для FK на действие: «входит ли действие в какое-то
// назначение» при замене набора действий разрешения (409 `action_in_use`).
@Index('IDX_grant_actions_permission_action_id', ['permissionActionId'])
export class GrantAction {
  @PrimaryColumn({
    name: 'grant_id',
    type: 'uuid',
    primaryKeyConstraintName: 'PK_grant_actions',
  })
  grantId!: string;

  @PrimaryColumn({
    name: 'permission_action_id',
    type: 'uuid',
    primaryKeyConstraintName: 'PK_grant_actions',
  })
  permissionActionId!: string;

  /** CASCADE: выбранные действия — часть назначения и удаляются вместе с ним. */
  @ManyToOne(() => Grant, { onDelete: 'CASCADE' })
  @JoinColumn({
    name: 'grant_id',
    foreignKeyConstraintName: 'FK_grant_actions_grant_id',
  })
  grant?: Grant;

  /**
   * RESTRICT: удалить действие, которое входит в конкретное назначение,
   * нельзя (спека 1.3.3: 409). Сервис проверяет это сам, FK — страховка.
   */
  @ManyToOne(() => PermissionAction, { onDelete: 'RESTRICT' })
  @JoinColumn({
    name: 'permission_action_id',
    foreignKeyConstraintName: 'FK_grant_actions_permission_action_id',
  })
  permissionAction?: PermissionAction;
}
