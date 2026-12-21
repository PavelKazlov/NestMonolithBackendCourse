import { Module, OnModuleInit } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { MailModule } from '@/core/mail/mail.module';
import { UserDeactivationHooks } from '@/modules/users/user-deactivation.hook';
import { UsersModule } from '@/modules/users/users.module';
import { LoginChallenge } from './login/login-challenge.entity';
import { LoginChallengeSecrets } from './login/login-challenge-secrets';
import { LoginDeactivationHook } from './login/login-deactivation.hook';
import { LoginAuditInterceptor } from './login/login-audit.interceptor';
import { LoginFailureLimiter } from './login/login-failure-limiter';
import { LoginController } from './login/login.controller';
import { LoginService } from './login/login.service';
import { LoginSettings } from './login/login.settings';
import { PasswordHasher } from './password/password-hasher';
import { ChallengeSecrets } from './registration/challenge-secrets';
import { RegistrationChallenge } from './registration/registration-challenge.entity';
import { RegistrationAuditInterceptor } from './registration/registration-audit.interceptor';
import { RegistrationController } from './registration/registration.controller';
import { RegistrationService } from './registration/registration.service';
import { RegistrationSettings } from './registration/registration.settings';
import { SessionController } from './session/session.controller';
import { SessionService } from './session/session.service';
import { AuthCookies } from './tokens/auth-cookies';
import { TokenService } from './tokens/token.service';

/**
 * Модуль аутентификации:
 * - регистрация (1.0): `registration/`;
 * - вход и email challenge (1.2): `login/`;
 * - JWT и cookies (1.2): `tokens/`;
 * - refresh, logout и проверка access (1.2): `session/`.
 *
 * С пользователями модуль работает только через `UsersService`.
 *
 * Экспорт `SessionService`: проверку access и пользователя вызывает
 * глобальный `AuthorizationGuard` (1.3). Отдельного AccessGuard больше нет:
 * его шаг стал частью единой цепочки.
 */
@Module({
  imports: [
    TypeOrmModule.forFeature([RegistrationChallenge, LoginChallenge]),
    UsersModule,
    MailModule,
  ],
  controllers: [RegistrationController, LoginController, SessionController],
  providers: [
    RegistrationService,
    RegistrationSettings,
    ChallengeSecrets,
    PasswordHasher,
    RegistrationAuditInterceptor,
    LoginService,
    LoginSettings,
    LoginChallengeSecrets,
    LoginFailureLimiter,
    LoginAuditInterceptor,
    LoginDeactivationHook,
    TokenService,
    AuthCookies,
    SessionService,
  ],
  exports: [SessionService],
})
export class AuthModule implements OnModuleInit {
  constructor(
    private readonly deactivationHooks: UserDeactivationHooks,
    private readonly loginDeactivation: LoginDeactivationHook,
  ) {}

  /** 1.5: блокировка пользователя гасит его открытую попытку входа. */
  onModuleInit(): void {
    this.deactivationHooks.register(this.loginDeactivation);
  }
}
