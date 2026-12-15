import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { RbacPolicyState } from '@/modules/rbac/entities/rbac-policy-state.entity';
import {
  POLICY_STATE_ID,
  RBAC_MANAGE_ACTION,
  RBAC_PERMISSION,
} from '@/modules/rbac/rbac.constants';
import { lastManagerError } from '@/modules/rbac/rbac.errors';

/**
 * Общие шаги любой транзакции, меняющей политику RBAC.
 *
 * Методы вызываются ТОЛЬКО внутри `@Transactional()`. Запросы идут через
 * репозиторий: `typeorm-transactional` подставляет в него соединение текущей
 * транзакции, поэтому увеличение версии и само изменение фиксируются или
 * откатываются вместе (спека 1.3.6: «изменение вместе с version + 1 в одной
 * транзакции»).
 */
@Injectable()
export class PolicyWriter {
  constructor(
    @InjectRepository(RbacPolicyState)
    private readonly state: Repository<RbacPolicyState>,
  ) {}

  /**
   * Одна административная транзакция политики (спека 1.3.2–1.3.5,
   * «Логика/шаги»):
   * 1. `version + 1` — заодно встаём в очередь административных изменений;
   * 2. само изменение (`change`): проверки 404/409/400 и запись;
   * 3. инвариант «остался носитель `rbac@manage`»;
   * 4. COMMIT (делает `@Transactional()` при выходе из метода).
   *
   * Исключение на любом шаге → ROLLBACK: откатываются и изменение, и версия
   * (спека 1.3.6, шаг 5). Другие процессы не увидят новой версии и не
   * станут загружать состояние, которого нет.
   *
   * Возвращает результат `change` и новую версию: сервис запишет аудит
   * ПОСЛЕ COMMIT, когда изменение точно сохранено (паттерн из 1.0: исход
   * возвращается из транзакции, побочные эффекты — после неё).
   */
  @Transactional()
  async apply<T>(
    change: () => Promise<T>,
  ): Promise<{ result: T; version: number }> {
    const version = await this.bumpVersion();
    const result = await change();
    await this.assertManagerRemains();
    return { result, version };
  }

  /**
   * `version + 1`. Вызывается ПЕРВЫМ шагом транзакции, и это важно.
   *
   * UPDATE берёт блокировку строки версии до конца транзакции. Вторая
   * административная транзакция на этом же UPDATE встанет в очередь и
   * продолжит только после COMMIT или ROLLBACK первой. Получается, что все
   * изменения политики выполняются строго по одному, и проверка
   * `assertManagerRemains` видит итог всех предыдущих изменений.
   *
   * Без очереди возможна гонка: два администратора одновременно снимают
   * роль `admin` друг с друга. Каждая транзакция видит «второй админ ещё
   * есть», обе коммитятся, и админов не остаётся.
   *
   * Блокировка берётся в начале, а не в конце: так все административные
   * транзакции захватывают ресурсы в одном порядке (сначала версия, потом
   * таблицы RBAC) и не могут ждать друг друга по кругу (deadlock).
   *
   * Почему `WITH ... SELECT`, а не просто `UPDATE ... RETURNING`: на
   * UPDATE и DELETE TypeORM возвращает из `query()` не строки, а пару
   * `[строки, число затронутых]`. Обёртка в CTE делает команду SELECT,
   * и результат — обычный массив строк, как у любого запроса.
   */
  async bumpVersion(): Promise<number> {
    const rows: { version: string }[] = await this.state.query(
      `WITH bumped AS (
         UPDATE rbac_policy_state
            SET version = version + 1, updated_at = now()
          WHERE id = $1
      RETURNING version)
       SELECT version FROM bumped`,
      [POLICY_STATE_ID],
    );
    if (rows.length === 0) throw new Error('rbac_policy_state row is missing');
    return Number(rows[0].version);
  }

  /**
   * Инвариант спеки: после изменения хотя бы один пользователь сохраняет
   * `rbac@manage`. Иначе — 409 `last_rbac_manager`, и вся транзакция
   * (вместе с увеличением версии) откатывается.
   *
   * Проверяется ИТОГ, а не конкретная операция. Право можно потерять
   * многими путями: снять роль с пользователя, удалить назначение, сузить
   * его действия, переименовать разрешение `rbac`, убрать у него действие
   * `manage`. Запрос по итоговому состоянию ловит все пути сразу, и новый
   * вид операции не сможет его обойти.
   *
   * Назначение даёт `rbac@manage`, если:
   * - оно «все действия» и у разрешения `rbac` есть действие `manage`
   *   (всё = все СУЩЕСТВУЮЩИЕ действия);
   * - или среди его явно выбранных действий есть `manage`.
   */
  async assertManagerRemains(): Promise<void> {
    const rows: { ok: boolean }[] = await this.state.query(
      `SELECT EXISTS (
         SELECT 1
           FROM user_roles ur
           JOIN grants g ON g.role_id = ur.role_id
           JOIN permissions p ON p.id = g.permission_id AND p.name = $1
          WHERE (g.all_actions AND EXISTS (
                  SELECT 1 FROM permission_actions pa
                   WHERE pa.permission_id = p.id AND pa.name = $2))
             OR EXISTS (
                  SELECT 1 FROM grant_actions ga
                    JOIN permission_actions pa ON pa.id = ga.permission_action_id
                   WHERE ga.grant_id = g.id AND pa.name = $2)
       ) AS ok`,
      [RBAC_PERMISSION, RBAC_MANAGE_ACTION],
    );
    if (!rows[0]?.ok) throw lastManagerError();
  }
}
