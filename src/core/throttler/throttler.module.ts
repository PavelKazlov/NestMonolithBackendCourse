import { Module } from '@nestjs/common';
import { ThrottlerModule as NestThrottlerModule } from '@nestjs/throttler';

import { ConfigModule } from '@/core/config/config.module';
import { ConfigService } from '@/core/config/config.service';
import {
  actorTracker,
  isOwnProfileRequest,
  sharedKey,
} from './profile-rate-limit';
import { isRateLimitEnabled, RateLimit } from './rate-limit.decorator';

/**
 * Rate limiting (ограничение частоты запросов) на базе @nestjs/throttler.
 *
 * Как это работает: на каждый запрос guard увеличивает счётчик с ключом
 * «класс + метод контроллера + имя лимита + IP клиента» и хранит его ttl мс.
 * Если счётчик превысил limit, запрос отклоняется с 429 ещё ДО контроллера.
 * Значит, не тратятся ни CPU на хеш пароля, ни SMTP на письмо.
 *
 * Лимитов несколько, у каждого своё имя:
 * - `default` — общий «потолок» для любого маршрута, где стоит guard;
 * - `registration` — отдельный порог для `register` и `resend` (спека 1.0,
 *   раздел 1.6: «rate limit на регистрацию и повторную отправку, числовой
 *   порог регистрации задаётся в конфигурации»);
 * - `login` и `refresh` — пороги задания 1.2.
 *
 * Особенность библиотеки: ThrottlerGuard применяет КАЖДЫЙ именованный лимит
 * к КАЖДОМУ маршруту, где он стоит. Чтобы `registration` не зацепил
 * посторонние маршруты (в 1.3 guard может стать глобальным), лимит включается
 * только явно: `skipIf` пропускает его, если на обработчике нет декоратора
 * `@RateLimitOn(RateLimit.Registration)`. Это opt-in вместо opt-out.
 *
 * Хранилище счётчиков — память процесса (по умолчанию). Для нескольких
 * экземпляров приложения за балансировщиком нужно общее хранилище (Redis),
 * иначе каждый экземпляр считает свой лимит, и фактический порог умножается
 * на число экземпляров.
 */
@Module({
  imports: [
    NestThrottlerModule.forRootAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (config: ConfigService) => [
        {
          name: 'default',
          ttl: Number(config.get('THROTTLE_GLOBAL_TTL')),
          limit: Number(config.get('THROTTLE_GLOBAL_LIMIT')),
        },
        {
          name: RateLimit.Registration,
          ttl: Number(config.get('REGISTRATION_RATE_TTL')),
          limit: Number(config.get('REGISTRATION_RATE_LIMIT')),
          skipIf: (context) =>
            !isRateLimitEnabled(context, RateLimit.Registration),
        },
        // Спека 1.2, раздел 1.6: «POST /auth/login допускает не более 30
        // запросов с IP за минуту ... Refresh — не более 30 запросов с IP за минуту».
        // Второй лимит login (5 НЕУСПЕШНЫХ проверок на email + IP) throttler
        // выразить не может: он считает все запросы, а не только неуспешные.
        // Его считает LoginFailureLimiter (modules/auth/login).
        {
          name: RateLimit.Login,
          ttl: Number(config.get('LOGIN_RATE_TTL')),
          limit: Number(config.get('LOGIN_RATE_LIMIT')),
          skipIf: (context) => !isRateLimitEnabled(context, RateLimit.Login),
        },
        {
          name: RateLimit.Refresh,
          ttl: Number(config.get('REFRESH_RATE_TTL')),
          limit: Number(config.get('REFRESH_RATE_LIMIT')),
          skipIf: (context) => !isRateLimitEnabled(context, RateLimit.Refresh),
        },
        // Спека 1.4, раздел 1.6: «собственный профиль и фотография допускают
        // не более 120 запросов пользователя за минуту, чужие — не более 60».
        // Отличия от лимитов выше:
        // - считаем по ПОЛЬЗОВАТЕЛЮ (`getTracker`), а не по IP: за одним NAT
        //   сидит целый офис, а один пользователь может менять IP;
        // - профиль и фото делят один счётчик (`generateKey` без имени
        //   маршрута): в спеке это один бюджет «профиль и фотография»;
        // - какой из двух лимитов считать, решает `skipIf`: id из пути равен
        //   id из сессии → `profile_self`, иначе → `profile_foreign`.
        {
          name: RateLimit.ProfileSelf,
          ttl: Number(config.get('PROFILE_RATE_TTL')),
          limit: Number(config.get('PROFILE_SELF_RATE_LIMIT')),
          getTracker: actorTracker,
          generateKey: sharedKey,
          skipIf: (context) =>
            !isRateLimitEnabled(context, RateLimit.ProfileSelf) ||
            !isOwnProfileRequest(context),
        },
        {
          name: RateLimit.ProfileForeign,
          ttl: Number(config.get('PROFILE_RATE_TTL')),
          limit: Number(config.get('PROFILE_FOREIGN_RATE_LIMIT')),
          getTracker: actorTracker,
          generateKey: sharedKey,
          skipIf: (context) =>
            !isRateLimitEnabled(context, RateLimit.ProfileForeign) ||
            isOwnProfileRequest(context),
        },
        // Спека 1.5, раздел 1.6: «PATCH и операции фотографии допускают не
        // более 30 изменяющих запросов пользователя за час». Тот же приём,
        // что у лимитов чтения: по пользователю и общий счётчик для всех
        // трёх операций (свой профиль или чужой — неважно).
        {
          name: RateLimit.ProfileUpdate,
          ttl: Number(config.get('PROFILE_UPDATE_RATE_TTL')),
          limit: Number(config.get('PROFILE_UPDATE_RATE_LIMIT')),
          getTracker: actorTracker,
          generateKey: sharedKey,
          skipIf: (context) =>
            !isRateLimitEnabled(context, RateLimit.ProfileUpdate),
        },
      ],
    }),
  ],
  // NestThrottlerModule глобальный: guard (`@UseGuards(AppThrottlerGuard)`)
  // в любом модуле получит опции и хранилище счётчиков без импорта.
  exports: [NestThrottlerModule],
})
export class ThrottlerModule {}
