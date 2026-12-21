import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import {
  UserActivationHook,
  UserActivationHooks,
} from './user-activation.hook';
import {
  UserDeactivationHook,
  UserDeactivationHooks,
} from './user-deactivation.hook';
import { User } from './user.entity';
import { UsersService } from './users.service';

/**
 * Модуль пользователей. Владеет таблицей `users`. Другие модули работают
 * с пользователями только через `UsersService`, а не через репозиторий
 * напрямую (граница модуля, глава 0.3 «модульный монолит»).
 */
@Module({
  // forFeature регистрирует Repository<User> для внедрения через @InjectRepository(User).
  imports: [TypeOrmModule.forFeature([User])],
  providers: [
    UsersService,
    UserActivationHooks,
    // UsersService просит порт `UserActivationHook`, а получает реестр.
    // Обработчики в реестр добавляют другие модули (RBAC, задание 1.1).
    { provide: UserActivationHook, useExisting: UserActivationHooks },
    // 1.5: то же для ухода из `active` (блокировка, позже удаление).
    UserDeactivationHooks,
    { provide: UserDeactivationHook, useExisting: UserDeactivationHooks },
  ],
  exports: [UsersService, UserActivationHooks, UserDeactivationHooks],
})
export class UsersModule {}
