import {
  Check,
  Column,
  Entity,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

/**
 * Таблица `rbac_policy_state` — одна строка с номером версии политики.
 *
 * Как работает версия:
 * - каждое административное изменение RBAC в ТОЙ ЖЕ транзакции делает
 *   `version = version + 1`. Откатилась транзакция — откатилась и версия;
 * - каждый процесс держит в памяти снимок политики с номером версии,
 *   из которой он построен. Перед проверкой доступа процесс сравнивает свой
 *   номер с номером в БД и при расхождении перезагружает снимок.
 * Так все процессы видят изменение со следующего запроса, без перезапуска
 * и без рассылки событий между процессами.
 *
 * Побочный эффект, который мы используем намеренно: `UPDATE` этой строки
 * блокирует её до конца транзакции. Значит, административные изменения
 * выполняются строго по очереди, и проверка «остался ли носитель
 * `rbac@manage`» не может проиграть гонку параллельному изменению.
 *
 * Строку `id = 1` вставляет миграция; CHECK не даст появиться второй.
 */
@Entity('rbac_policy_state')
@Check('CHK_rbac_policy_state_single_row', '"id" = 1')
@Check('CHK_rbac_policy_state_version', '"version" >= 0')
export class RbacPolicyState {
  @PrimaryColumn('smallint', {
    primaryKeyConstraintName: 'PK_rbac_policy_state',
  })
  id!: number;

  /**
   * `bigint`: версия только растёт. Драйвер `pg` отдаёт bigint строкой
   * (в JS number теряет точность после 2^53), поэтому в коде её приводит
   * `Number()`: до 2^53 изменений политики не доживёт ни одна система.
   */
  @Column({ type: 'bigint', default: 0 })
  version!: string;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
