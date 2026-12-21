import { Injectable } from '@nestjs/common';

/**
 * Порт «что ещё сделать, когда пользователь перестал быть active» (1.5).
 *
 * Зеркало `UserActivationHook`. Спека 1.5, шаг 12 PATCH: «при переходе в
 * blocked погасить непогашенные login- и email-change challenge с причиной
 * `user_inactive`». Попытки входа принадлежат модулю auth, смены email —
 * модулю profile, а статус меняет users. Чтобы users не зависел от обоих,
 * он вызывает порт, а модули сами регистрируют свои обработчики в реестре.
 *
 * `UsersService` вызывает `onDeactivated(userId)` ВНУТРИ транзакции смены
 * статуса: погашение попыток фиксируется вместе со статусом или не
 * фиксируется вовсе. Ошибка обработчика откатывает блокировку.
 *
 * Пригодится и удалению (1.6): `active/blocked → deleting` — тоже уход
 * из `active`.
 */
export abstract class UserDeactivationHook {
  abstract onDeactivated(userId: string): Promise<void>;
}

/** Реестр обработчиков; он и есть реализация порта для `UsersService`. */
@Injectable()
export class UserDeactivationHooks extends UserDeactivationHook {
  private readonly hooks: UserDeactivationHook[] = [];

  register(hook: UserDeactivationHook): void {
    this.hooks.push(hook);
  }

  /** Последовательно: все пишут в одну транзакцию через одно соединение. */
  async onDeactivated(userId: string): Promise<void> {
    for (const hook of this.hooks) {
      await hook.onDeactivated(userId);
    }
  }
}
