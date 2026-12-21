import { Module } from '@nestjs/common';

import { StorageModule } from '@/core/storage/storage.module';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { UsersModule } from '@/modules/users/users.module';
import { ProfileController } from './profile.controller';
import { ProfileService } from './profile.service';

/**
 * Профиль пользователя (задание 1.4): `GET /users/{id}` и его фото.
 *
 * Отдельный модуль, а не часть `UsersModule`, из-за направления
 * зависимостей: RBAC уже зависит от users (хук активации, блокировки), а
 * профилю нужен RBAC (`users@read_any`). Положи контроллер в `UsersModule` —
 * получился бы цикл users ↔ rbac. Здесь граф прямой:
 * profile → rbac → users, profile → users, profile → storage.
 *
 * Изменение профиля (1.5) добавится сюда же.
 */
@Module({
  imports: [UsersModule, RbacModule, StorageModule],
  controllers: [ProfileController],
  providers: [ProfileService],
})
export class ProfileModule {}
