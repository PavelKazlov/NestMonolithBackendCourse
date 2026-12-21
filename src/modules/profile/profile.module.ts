import { Module, OnModuleInit } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { MailModule } from '@/core/mail/mail.module';
import { StorageModule } from '@/core/storage/storage.module';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { UserDeactivationHooks } from '@/modules/users/user-deactivation.hook';
import { UsersModule } from '@/modules/users/users.module';
import { EmailChangeController } from './email-change.controller';
import { EmailChangeChallenge } from './email-change/email-change-challenge.entity';
import { EmailChangeCanceller } from './email-change/email-change-canceller';
import { EmailChangeMailLimiter } from './email-change/email-change-mail-limiter';
import { EmailChangeSecrets } from './email-change/email-change-secrets';
import { EmailChangeService } from './email-change/email-change.service';
import { PhotoUpdateService } from './photo/photo-update.service';
import { StorageCleanupJob } from './photo/storage-cleanup-job.entity';
import { StorageCleanupService } from './photo/storage-cleanup.service';
import { ProfileAccess } from './profile-access';
import { ProfileUpdateController } from './profile-update.controller';
import { ProfileController } from './profile.controller';
import { ProfileService } from './profile.service';
import { ProfileUpdateService } from './update/profile-update.service';

/**
 * Профиль пользователя: просмотр (1.4) и изменение (1.5).
 *
 * Отдельный модуль, а не часть `UsersModule`, из-за направления
 * зависимостей: RBAC уже зависит от users (хук активации, блокировки), а
 * профилю нужен RBAC (`users@*_any`, инвариант `rbac@manage`). Положи
 * контроллеры в `UsersModule` — получился бы цикл users ↔ rbac. Здесь граф
 * прямой: profile → rbac → users, profile → users, profile → storage, mail.
 *
 * Внутри:
 * - `update/` — PATCH профиля;
 * - `photo/` — загрузка/очистка фото и задания очистки хранилища;
 * - `email-change/` — смена email через письмо.
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([EmailChangeChallenge, StorageCleanupJob]),
    UsersModule,
    RbacModule,
    StorageModule,
    MailModule,
  ],
  controllers: [
    ProfileController,
    ProfileUpdateController,
    EmailChangeController,
  ],
  providers: [
    ProfileAccess,
    ProfileService,
    ProfileUpdateService,
    PhotoUpdateService,
    StorageCleanupService,
    EmailChangeService,
    EmailChangeSecrets,
    EmailChangeMailLimiter,
    EmailChangeCanceller,
  ],
})
export class ProfileModule implements OnModuleInit {
  constructor(
    private readonly deactivationHooks: UserDeactivationHooks,
    private readonly emailChallenges: EmailChangeCanceller,
  ) {}

  /** 1.5: блокировка пользователя гасит его открытый email challenge. */
  onModuleInit(): void {
    this.deactivationHooks.register(this.emailChallenges);
  }
}
