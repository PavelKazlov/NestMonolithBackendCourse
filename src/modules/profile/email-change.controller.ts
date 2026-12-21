import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Param,
  Post,
} from '@nestjs/common';
import {
  ApiAcceptedResponse,
  ApiBadRequestResponse,
  ApiConflictResponse,
  ApiOkResponse,
  ApiOperation,
  ApiParam,
  ApiServiceUnavailableResponse,
  ApiTags,
  ApiTooManyRequestsResponse,
} from '@nestjs/swagger';

import { ErrorResponse } from '@/modules/auth/registration/dto/registration-responses.dto';
import { CurrentUserId } from '@/modules/auth/session/current-user.decorator';
import { Authorize } from '@/modules/authorization/route-access';
import { UserProfileResponse } from './dto/user-profile.response';
import {
  ConfirmEmailChangeDto,
  EmailChangeAcceptedResponse,
  ResendEmailChangeDto,
  StartEmailChangeDto,
  toEmailChangeConfirmation,
} from './email-change/email-change.dto';
import { EmailChangeService } from './email-change/email-change.service';
import { ParseUserIdPipe } from './user-id.pipe';

const USER_ID_PARAM = ApiParam({
  name: 'userId',
  description: 'Только свой id: смену email подтверждает сам владелец',
});

/**
 * Смена email владельцем через письмо (задание 1.5, 1.3.2–1.3.3).
 *
 * Все три операции защищённые (`users@update`): даже confirm требует
 * действующую сессию того же пользователя — письмо доказывает доступ
 * к ящику, но не личность. Чужой id → 403 до поиска.
 *
 * Отдельного throttler здесь нет: частоту писем ограничивают пауза
 * 60 секунд и счётчик 5 писем в час (`EmailChangeMailLimiter`), а подбор
 * кода — 5 вводов на challenge.
 */
@ApiTags('users: email change')
@Controller('users')
export class EmailChangeController {
  constructor(private readonly emailChange: EmailChangeService) {}

  @Post(':userId/email-change')
  @HttpCode(HttpStatus.ACCEPTED)
  @Authorize('users', 'update')
  @USER_ID_PARAM
  @ApiOperation({
    summary: 'Начать смену email',
    description:
      'Код или ссылка уходит на новый адрес. Способ выбирает сервер ' +
      '(`EMAIL_CHANGE_METHOD`). Секрета в ответе нет.',
  })
  @ApiAcceptedResponse({ type: EmailChangeAcceptedResponse })
  @ApiBadRequestResponse({
    type: ErrorResponse,
    description: 'validation_failed',
  })
  @ApiConflictResponse({
    type: ErrorResponse,
    description: 'email_taken | email_unchanged',
  })
  @ApiTooManyRequestsResponse({
    type: ErrorResponse,
    description: 'resend_too_soon | rate_limited',
  })
  @ApiServiceUnavailableResponse({
    type: ErrorResponse,
    description: 'mail_delivery_failed (с challengeId и retryAfterSeconds)',
  })
  start(
    @CurrentUserId() actorUserId: string,
    @Param('userId', ParseUserIdPipe) userId: string,
    @Body() dto: StartEmailChangeDto,
  ): Promise<EmailChangeAcceptedResponse> {
    return this.emailChange.start(actorUserId, userId, dto.newEmail);
  }

  @Post(':userId/email-change/resend')
  @HttpCode(HttpStatus.ACCEPTED)
  @Authorize('users', 'update')
  @USER_ID_PARAM
  @ApiOperation({
    summary: 'Отправить код или ссылку ещё раз',
    description: 'Не раньше 60 секунд; новый секрет, TTL и счётчик заново.',
  })
  @ApiAcceptedResponse({ type: EmailChangeAcceptedResponse })
  @ApiBadRequestResponse({
    type: ErrorResponse,
    description: 'confirmation_invalid | validation_failed',
  })
  @ApiConflictResponse({
    type: ErrorResponse,
    description: 'email_change_overridden | email_taken',
  })
  @ApiTooManyRequestsResponse({
    type: ErrorResponse,
    description: 'resend_too_soon | attempts_exhausted | rate_limited',
  })
  resend(
    @CurrentUserId() actorUserId: string,
    @Param('userId', ParseUserIdPipe) userId: string,
    @Body() dto: ResendEmailChangeDto,
  ): Promise<EmailChangeAcceptedResponse> {
    return this.emailChange.resend(actorUserId, userId, dto.challengeId);
  }

  @Post(':userId/email-change/confirm')
  @HttpCode(HttpStatus.OK)
  @Authorize('users', 'update')
  @USER_ID_PARAM
  @ApiOperation({
    summary: 'Подтвердить новый email',
    description:
      '`{challengeId, code}` или `{token}` из фрагмента ссылки. Нужна ' +
      'действующая сессия того же пользователя.',
  })
  @ApiOkResponse({ type: UserProfileResponse })
  @ApiBadRequestResponse({
    type: ErrorResponse,
    description: 'confirmation_invalid | validation_failed',
  })
  @ApiConflictResponse({
    type: ErrorResponse,
    description: 'email_taken | email_change_overridden',
  })
  @ApiTooManyRequestsResponse({
    type: ErrorResponse,
    description: 'attempts_exhausted',
  })
  confirm(
    @CurrentUserId() actorUserId: string,
    @Param('userId', ParseUserIdPipe) userId: string,
    @Body() dto: ConfirmEmailChangeDto,
  ): Promise<UserProfileResponse> {
    return this.emailChange.confirm(
      actorUserId,
      userId,
      toEmailChangeConfirmation(dto),
    );
  }
}
