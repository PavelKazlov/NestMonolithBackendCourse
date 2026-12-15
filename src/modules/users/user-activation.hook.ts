import { Injectable } from '@nestjs/common';

/**
 * Порт «что ещё сделать, когда пользователь стал active».
 *
 * Спека 1.0 (раздел 1.1) и 1.1 (раздел 1.1): роль `user` назначается
 * «в той же транзакции, в которой регистрация переводит пользователя
 * в active». Назначает её модуль RBAC, а переводит в active модуль users.
 *
 * 1. `UsersService` вызывает `onActivated(userId)` ВНУТРИ своей транзакции
 *    в обоих местах, где пользователь становится active:
 *    - регистрация без подтверждения (`createActive`);
 *    - успешное подтверждение (`activate`).
 * 2. Реализация порта — реестр `UserActivationHooks`: он вызывает по очереди
 *    все зарегистрированные обработчики. Пока их нет (задание 1.0), он
 *    ничего не делает.
 * 3. Модуль RBAC (1.1) при старте регистрирует в реестре свой обработчик
 *    (`RbacUserActivationHook`, вставка в `user_roles`).
 *
 * Почему реестр, а не просто `{ provide: UserActivationHook, useClass:
 * RbacUserActivationHook }` в UsersModule, как планировалось в 1.0. RBAC
 * сам зависит от users: проверяет существование пользователя через
 * `UsersService`. Если бы и UsersModule импортировал RbacModule, модули
 * зависели бы друг от друга по кругу (Nest потребовал бы `forwardRef`).
 * С реестром зависимость одна и направлена от RBAC к users — тот же приём,
 * что у `ReadinessRegistry`.
 *
 * Почему запись роли попадёт в ту же транзакцию без передачи `EntityManager`:
 * `typeorm-transactional` хранит текущую транзакцию в AsyncLocalStorage
 * (контексте асинхронного вызова). Любой репозиторий, вызванный внутри
 * `@Transactional()`-метода, автоматически работает в этой транзакции.
 * Если вставка роли упадёт, откатится и смена статуса. Пользователь не
 * останется «active без роли».
 *
 * Это пример принципа инверсии зависимостей (DIP): модуль users объявляет,
 * ЧТО ему нужно, а модуль RBAC решает, КАК это сделать. Users не зависит от RBAC.
 */
export abstract class UserActivationHook {
  /** Вызывается в транзакции активации. Ошибка внутри откатывает активацию. */
  abstract onActivated(userId: string): Promise<void>;
}

/** Реестр обработчиков активации; он и есть реализация порта для UsersService. */
@Injectable()
export class UserActivationHooks extends UserActivationHook {
  private readonly hooks: UserActivationHook[] = [];

  register(hook: UserActivationHook): void {
    this.hooks.push(hook);
  }

  /** Последовательно: обработчики пишут в одну транзакцию через одно соединение. */
  async onActivated(userId: string): Promise<void> {
    for (const hook of this.hooks) {
      await hook.onActivated(userId);
    }
  }
}
