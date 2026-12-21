import {
  Body,
  Controller,
  Delete,
  HttpCode,
  HttpStatus,
  Param,
  Patch,
  Put,
  Req,
  UseGuards,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiBody,
  ApiConflictResponse,
  ApiConsumes,
  ApiNoContentResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiOperation,
  ApiParam,
  ApiPayloadTooLargeResponse,
  ApiServiceUnavailableResponse,
  ApiTags,
  ApiTooManyRequestsResponse,
  ApiUnsupportedMediaTypeResponse,
} from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import type { FastifyRequest } from 'fastify';

import { AppThrottlerGuard } from '@/core/throttler/app-throttler.guard';
import { RateLimit, RateLimitOn } from '@/core/throttler/rate-limit.decorator';
import { ErrorResponse } from '@/modules/auth/registration/dto/registration-responses.dto';
import { CurrentUserId } from '@/modules/auth/session/current-user.decorator';
import { Authorize } from '@/modules/authorization/route-access';
import { UserProfileResponse } from './dto/user-profile.response';
import { readPhotoUpload } from './photo/photo-upload.reader';
import { PhotoUpdateService } from './photo/photo-update.service';
import { ProfileUpdateService } from './update/profile-update.service';
import { UpdateProfileDto } from './update/update-profile.dto';
import { ParseUserIdPipe } from './user-id.pipe';

const USER_ID_PARAM = ApiParam({
  name: 'userId',
  description: '1–128 символов: латиница, цифры, `_`, `-`',
});

/**
 * Изменение профиля и фотографии (задание 1.5).
 *
 * Цепочка для всех трёх операций:
 * 1. глобальный `AuthorizationGuard` (1.3): access → `active` → CSRF для
 *    изменяющего запроса → `users@update` (декларация `@Authorize`) →
 *    иначе 401/403/503;
 * 2. `AppThrottlerGuard`: 30 изменяющих запросов ПОЛЬЗОВАТЕЛЯ за час,
 *    один счётчик на PATCH и обе операции с фото (спека 1.6) → 429;
 * 3. pipes: формат `userId` и тело PATCH → 400;
 * 4. сервис: `users@update_any` (чужая цель; для PATCH ещё `email`/`status`)
 *    ДО поиска → 404 → 409 статуса → запись.
 *
 * Фактический порядок 401 → 403 → 429 → 400 → 403 `update_any` → 404 — тот
 * же, что согласован в 1.4: до допуска ни валидация, ни обработчик не
 * выполняются, а формат тела и id не секрет.
 */
@ApiTags('users: profile update')
@Controller('users')
@UseGuards(AppThrottlerGuard)
@SkipThrottle({ default: true })
export class ProfileUpdateController {
  constructor(
    private readonly profiles: ProfileUpdateService,
    private readonly photos: PhotoUpdateService,
  ) {}

  @Patch(':userId')
  @Authorize('users', 'update')
  @RateLimitOn(RateLimit.ProfileUpdate)
  @USER_ID_PARAM
  @ApiOperation({
    summary: 'Изменить профиль',
    description:
      'Self — только `displayName`. С `users@update_any` — чужой профиль, ' +
      '`email` и `status` (`active`/`blocked`). Неизвестное или повторное ' +
      'поле, пустое тело — 400 целиком.',
  })
  @ApiOkResponse({ type: UserProfileResponse })
  @ApiBadRequestResponse({
    type: ErrorResponse,
    description: 'validation_failed | invalid_user_id | invalid_json',
  })
  @ApiNotFoundResponse({ type: ErrorResponse, description: 'user_not_found' })
  @ApiConflictResponse({
    type: ErrorResponse,
    description: 'email_taken | user_state_conflict | last_rbac_manager',
  })
  @ApiTooManyRequestsResponse({
    type: ErrorResponse,
    description: 'rate_limited',
  })
  update(
    @CurrentUserId() actorUserId: string,
    @Param('userId', ParseUserIdPipe) userId: string,
    @Body() dto: UpdateProfileDto,
  ): Promise<UserProfileResponse> {
    return this.profiles.update(actorUserId, userId, dto);
  }

  /**
   * Тело не разбирается заранее: `readPhotoUpload` читает поток multipart
   * уже внутри сервиса, после проверки `users@update_any`.
   */
  @Put(':userId/photo')
  @Authorize('users', 'update')
  @RateLimitOn(RateLimit.ProfileUpdate)
  @USER_ID_PARAM
  @ApiOperation({
    summary: 'Загрузить или заменить фотографию',
    description:
      'Ровно одна часть `file`: JPEG, PNG или WebP до 5 МиБ, 64–4096 px. ' +
      'Сервер перекодирует в WebP ≤1024×1024 без метаданных.',
  })
  @ApiConsumes('multipart/form-data')
  @ApiBody({
    schema: {
      type: 'object',
      required: ['file'],
      properties: { file: { type: 'string', format: 'binary' } },
    },
  })
  @ApiOkResponse({ type: UserProfileResponse })
  @ApiBadRequestResponse({
    type: ErrorResponse,
    description: 'invalid_multipart | invalid_image | invalid_user_id',
  })
  @ApiNotFoundResponse({ type: ErrorResponse, description: 'user_not_found' })
  @ApiConflictResponse({
    type: ErrorResponse,
    description: 'user_state_conflict',
  })
  @ApiPayloadTooLargeResponse({
    type: ErrorResponse,
    description: 'file_too_large',
  })
  @ApiUnsupportedMediaTypeResponse({
    type: ErrorResponse,
    description: 'unsupported_media_type',
  })
  @ApiTooManyRequestsResponse({
    type: ErrorResponse,
    description: 'rate_limited',
  })
  @ApiServiceUnavailableResponse({
    type: ErrorResponse,
    description: 'photo_storage_unavailable | authorization_unavailable',
  })
  uploadPhoto(
    @CurrentUserId() actorUserId: string,
    @Param('userId', ParseUserIdPipe) userId: string,
    @Req() request: FastifyRequest,
  ): Promise<UserProfileResponse> {
    return this.photos.upload(actorUserId, userId, () =>
      readPhotoUpload(request),
    );
  }

  @Delete(':userId/photo')
  @HttpCode(HttpStatus.NO_CONTENT)
  @Authorize('users', 'update')
  @RateLimitOn(RateLimit.ProfileUpdate)
  @USER_ID_PARAM
  @ApiOperation({
    summary: 'Очистить фотографию',
    description:
      'Ссылка удаляется сразу, объект — фоновым заданием. Фото не было — ' +
      'тоже 204, без изменения `updatedAt`.',
  })
  @ApiNoContentResponse({ description: 'Фото очищено или его не было' })
  @ApiNotFoundResponse({ type: ErrorResponse, description: 'user_not_found' })
  @ApiConflictResponse({
    type: ErrorResponse,
    description: 'user_state_conflict',
  })
  @ApiTooManyRequestsResponse({
    type: ErrorResponse,
    description: 'rate_limited',
  })
  clearPhoto(
    @CurrentUserId() actorUserId: string,
    @Param('userId', ParseUserIdPipe) userId: string,
  ): Promise<void> {
    return this.photos.clear(actorUserId, userId);
  }
}
