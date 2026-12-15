import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { AuditLogger } from '@/core/audit/audit-logger';
import { UserActivationHook } from '@/modules/users/user-activation.hook';
import { UserRole } from './entities/user-role.entity';
import { ROLE_USER } from './rbac.constants';

/**
 * Роль `user` при переходе пользователя в `active` (спека 1.1, сценарий 7):
 * «назначается в той же транзакции, в которой регистрация переводит
 * пользователя в active, если эта связь ещё не существует».
 *
 * - Та же транзакция: метод вызывается из `@Transactional()`-метода
 *   UsersService, а репозиторий сам подхватывает текущую транзакцию.
 *   Упала вставка роли — откатилась и активация.
 * - «Если ещё не существует»: `ON CONFLICT DO NOTHING` по первичному ключу
 *   `(user_id, role_id)`. Повторный вызов ничего не сломает.
 * - Состав прав выбирает RBAC, а не запрос регистрации: роль ищется по имени
 *   в таблице `roles`, клиент на неё не влияет.
 * - `pending` роль не получает: хук вызывается только при активации.
 *
 * Версию политики хук НЕ увеличивает, и это осознанно. Версия нужна, чтобы
 * процессы узнали об устаревшем снимке. В снимке нет связей «пользователь →
 * роль» (их читают из БД на каждом запросе), поэтому новая строка
 * `user_roles` снимок не меняет. К тому же увеличение версии взяло бы
 * блокировку строки версии, и каждая регистрация вставала бы в очередь
 * с административными изменениями RBAC.
 */
@Injectable()
export class RbacUserActivationHook extends UserActivationHook {
  constructor(
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
    private readonly audit: AuditLogger,
  ) {
    super();
  }

  async onActivated(userId: string): Promise<void> {
    const inserted: unknown[] = await this.userRoles.query(
      `INSERT INTO user_roles (user_id, role_id)
       SELECT $1, r.id FROM roles r WHERE r.name = $2
       ON CONFLICT DO NOTHING
       RETURNING role_id`,
      [userId, ROLE_USER],
    );
    if (inserted.length > 0) {
      this.audit.info('rbac.default_role.assigned', {
        userId,
        role: ROLE_USER,
      });
      return;
    }
    // Ничего не вставлено: либо роль уже назначена (нормально), либо роли
    // `user` нет — RBAC ещё не загружен или администратор её удалил. Во втором
    // случае активация всё равно проходит: регистрация не должна ломаться
    // из-за политики. Пользователь просто останется без прав, и это видно
    // в аудите.
    const exists: unknown[] = await this.userRoles.query(
      'SELECT 1 FROM roles WHERE name = $1',
      [ROLE_USER],
    );
    if (exists.length === 0) {
      this.audit.warn('rbac.default_role.missing', { userId, role: ROLE_USER });
    }
  }
}
