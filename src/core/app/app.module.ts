import { Module } from '@nestjs/common';
import { ScheduleModule } from '@nestjs/schedule';

import { AuditModule } from '@/core/audit/audit.module';
import { ConfigModule } from '@/core/config/config.module';
import { DatabaseModule } from '@/core/database/database.module';
import { HealthModule } from '@/core/health/health.module';
import { LoggerModule } from '@/core/logger/logger.module';
import { SecurityModule } from '@/core/security/security.module';
import { ThrottlerModule } from '@/core/throttler/throttler.module';

/**
 *
 * Application modules
 *
 */
import { AuthModule } from '@/modules/auth/auth.module';
import { AuthorizationModule } from '@/modules/authorization/authorization.module';
import { ProfileModule } from '@/modules/profile/profile.module';
import { RbacModule } from '@/modules/rbac/rbac.module';
import { UsersModule } from '@/modules/users/users.module';

/**
 * Корневой модуль. Собирает инфраструктуру (core) и фиче-модули (modules).
 */
@Module({
  imports: [
    ConfigModule,
    LoggerModule,
    DatabaseModule,
    HealthModule,
    ThrottlerModule,
    AuditModule,
    SecurityModule,
    // Планировщик фоновых задач (@Cron, @Interval). Понадобится для воркеров:
    // удаление пользователей (1.6), очистка хранилища (1.5), сохранение и
    // retention результатов трансформаций (2.3, 2.4).
    ScheduleModule.forRoot(),
    /**
     *
     * Application modules
     *
     */
    UsersModule,
    AuthModule,
    RbacModule,
    // 1.3: глобальная цепочка access → user → CSRF → RBAC для всех маршрутов.
    AuthorizationModule,
    // 1.4: просмотр профиля и фото (`GET /users/{id}`, `/users/{id}/photo`).
    ProfileModule,
  ],
})
export class AppModule {}
