import {
  Controller,
  Get,
  Param,
  Res,
  StreamableFile,
  UseGuards,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiOperation,
  ApiParam,
  ApiProduces,
  ApiServiceUnavailableResponse,
  ApiTags,
  ApiTooManyRequestsResponse,
} from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import type { FastifyReply } from 'fastify';

import { AppThrottlerGuard } from '@/core/throttler/app-throttler.guard';
import { RateLimit, RateLimitOn } from '@/core/throttler/rate-limit.decorator';
import { ErrorResponse } from '@/modules/auth/registration/dto/registration-responses.dto';
import { CurrentUserId } from '@/modules/auth/session/current-user.decorator';
import { Authorize } from '@/modules/authorization/route-access';
import { UserProfileResponse } from './dto/user-profile.response';
import { ProfileService } from './profile.service';
import { ParseUserIdPipe } from './user-id.pipe';

/** Описание параметра пути для OpenAPI: одно на обе операции. */
const USER_ID_PARAM = ApiParam({
  name: 'userId',
  description: '1–128 символов: латиница, цифры, `_`, `-`',
  example: '0b6f3c4e-2d1a-4f5b-9c8d-7e6f5a4b3c2d',
});

/**
 * Просмотр профиля пользователя (задание 1.4).
 *
 * Цепочка для обеих операций:
 * 1. глобальный `AuthorizationGuard` (1.3): access → `active` →
 *    `users@read` (декларация `@Authorize` ниже) → иначе 401/403/503;
 * 2. `AppThrottlerGuard`: лимит на ПОЛЬЗОВАТЕЛЯ — 120/мин свой профиль,
 *    60/мин чужие (спека 1.6) → 429;
 * 3. `ParseUserIdPipe`: формат id → 400;
 * 4. `ProfileService`: `users@read_any` для чужого id → поиск → 404 →
 *    проектор.
 *
 * `@SkipThrottle({ default: true })` выключает общий лимит `default`
 * (10 запросов за 10 с с IP): иначе он сработал бы раньше 120 в минуту
 * из спеки. Именованные лимиты профиля включены через `@RateLimitOn`.
 *
 * Чтение не меняет состояние, поэтому CSRF-заголовок не нужен (guard
 * проверяет CSRF только у POST/PUT/PATCH/DELETE), но аутентификация и RBAC
 * выполняются как у любой защищённой операции.
 */
@ApiTags('users: profile')
@Controller('users')
@UseGuards(AppThrottlerGuard)
@SkipThrottle({ default: true })
export class ProfileController {
  constructor(private readonly profiles: ProfileService) {}

  @Get(':userId')
  @Authorize('users', 'read')
  @RateLimitOn(RateLimit.ProfileSelf, RateLimit.ProfileForeign)
  @USER_ID_PARAM
  @ApiOperation({
    summary: 'Профиль пользователя (safe profile)',
    description:
      'Свой профиль — `users@read`; чужой — дополнительно `users@read_any`, ' +
      'проверяется до поиска. Ответ всегда из семи полей.',
  })
  @ApiOkResponse({ type: UserProfileResponse })
  @ApiBadRequestResponse({
    type: ErrorResponse,
    description: 'invalid_user_id',
  })
  @ApiNotFoundResponse({ type: ErrorResponse, description: 'user_not_found' })
  @ApiTooManyRequestsResponse({
    type: ErrorResponse,
    description: 'rate_limited',
  })
  getProfile(
    @CurrentUserId() actorUserId: string,
    @Param('userId', ParseUserIdPipe) userId: string,
  ): Promise<UserProfileResponse> {
    return this.profiles.getProfile(actorUserId, userId);
  }

  /**
   * Фото отдаётся потоком: `StreamableFile` передаёт поток в Fastify, и
   * файл не читается в память целиком.
   *
   * `@Res({ passthrough: true })` — доступ к ответу только ради заголовков;
   * тело по-прежнему отправляет Nest (иначе пришлось бы вызывать
   * `reply.send` вручную и потерять интерцепторы и фильтр ошибок).
   *
   * Заголовки (спека 1.4, 1.3.2):
   * - `Content-Type: image/webp` — тип задаёт сервер, а не имя файла;
   * - `X-Content-Type-Options: nosniff` — браузер не «угадывает» тип
   *   (иначе подложенный HTML мог бы исполниться как страница);
   * - `Cache-Control: private, max-age=300` — кешировать может только
   *   браузер владельца сессии, не общий прокси, и не дольше 5 минут.
   * Имени файла, EXIF, заголовков хранилища в ответе нет.
   */
  @Get(':userId/photo')
  @Authorize('users', 'read')
  @RateLimitOn(RateLimit.ProfileSelf, RateLimit.ProfileForeign)
  @USER_ID_PARAM
  @ApiOperation({
    summary: 'Фотография профиля (image/webp)',
    description:
      'Те же проверки, что у профиля. Ключ и путь хранилища не раскрываются.',
  })
  @ApiProduces('image/webp')
  @ApiOkResponse({
    description: 'Нормализованный WebP',
    schema: { type: 'string', format: 'binary' },
  })
  @ApiBadRequestResponse({
    type: ErrorResponse,
    description: 'invalid_user_id',
  })
  @ApiNotFoundResponse({
    type: ErrorResponse,
    description: 'user_not_found | photo_not_found',
  })
  @ApiTooManyRequestsResponse({
    type: ErrorResponse,
    description: 'rate_limited',
  })
  @ApiServiceUnavailableResponse({
    type: ErrorResponse,
    description: 'photo_unavailable | authorization_unavailable',
  })
  async getPhoto(
    @CurrentUserId() actorUserId: string,
    @Param('userId', ParseUserIdPipe) userId: string,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<StreamableFile> {
    const photo = await this.profiles.getPhoto(actorUserId, userId);
    void reply.header('X-Content-Type-Options', 'nosniff');
    void reply.header('Cache-Control', 'private, max-age=300');
    return new StreamableFile(photo.body, {
      type: 'image/webp',
      length: photo.size,
    });
  }
}
