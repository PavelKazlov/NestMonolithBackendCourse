import {
  Check,
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

import {
  RBAC_DESCRIPTION_MAX_LENGTH,
  RBAC_NAME_MAX_LENGTH,
  RBAC_NAME_SQL_CHECK,
} from '@/modules/rbac/rbac.constants';

export const ROLES_NAME_UNIQUE = 'UQ_roles_name';

/**
 * Таблица `roles` — роль как набор рабочих полномочий (`user`, `admin`,
 * `support`). Сама по себе роль ничего не разрешает: права ей дают строки
 * `grants`, а пользователю роль даёт строка `user_roles`.
 */
@Entity('roles')
// Уникальность нормализованного имени обеспечивает БД (спека 1.1, 1.3.2).
// Проверка «SELECT по имени перед INSERT» не спасает от двух параллельных
// созданий: обе увидят «имя свободно». Индекс пропустит только одну вставку,
// вторая получит 23505, и сервис превратит её в 409.
@Index(ROLES_NAME_UNIQUE, ['name'], { unique: true })
// Тот же шаблон, что в DTO. Строка с именем `Admin` или ` admin` не попадёт
// в таблицу даже в обход API: снимок политики сравнивает имена побайтово.
@Check('CHK_roles_name', RBAC_NAME_SQL_CHECK('name'))
export class Role {
  /** UUID генерирует сервер (спека: «идентификатор генерирует сервер»). */
  @PrimaryColumn('uuid', { primaryKeyConstraintName: 'PK_roles' })
  id!: string;

  @Column({ type: 'varchar', length: RBAC_NAME_MAX_LENGTH })
  name!: string;

  /** Пустое описание хранится как `null`, а не как `''` (спека 1.3.2). */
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
}
