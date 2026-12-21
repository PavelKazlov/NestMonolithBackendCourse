import { BadRequestException } from '@nestjs/common';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Transform } from 'class-transformer';
import {
  IsEmail,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
  ValidateIf,
} from 'class-validator';

import { normalizeEmail } from '@/modules/auth/registration/dto/register.dto';
import { ConfirmationMethod } from '@/modules/auth/registration/registration-challenge.entity';

/** Тело `POST /users/{id}/email-change`. Способ клиент НЕ выбирает. */
export class StartEmailChangeDto {
  @ApiProperty({ example: 'new@example.com', maxLength: 254 })
  @Transform(({ value }) => normalizeEmail(value))
  @IsString({ message: 'newEmail must be a string' })
  @IsEmail({}, { message: 'newEmail must be a valid email address' })
  @MaxLength(254, { message: 'newEmail must be at most 254 characters long' })
  newEmail!: string;
}

/** Тело `POST /users/{id}/email-change/resend`. */
export class ResendEmailChangeDto {
  @ApiProperty({ format: 'uuid', description: 'challengeId из ответа 202' })
  @IsUUID('all', { message: 'challengeId must be a UUID' })
  challengeId!: string;
}

/** Токен magic link: `<challengeId>.<43 символа base64url>`. */
const MAGIC_LINK_TOKEN_PATTERN =
  /^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43})$/i;

/**
 * Тело `POST /users/{id}/email-change/confirm` — ровно один вариант
 * (спека 1.5, 1.3.3):
 *   OTP:        { "challengeId": "<uuid>", "code": "123456" }
 *   magic link: { "token": "<challengeId>.<secret>" }
 * Устроено как `ConfirmLoginDto` (1.2).
 */
export class ConfirmEmailChangeDto {
  @ApiPropertyOptional({ format: 'uuid', description: 'Для OTP' })
  @ValidateIf(
    (o: ConfirmEmailChangeDto) =>
      o.challengeId !== undefined || o.token === undefined,
  )
  @IsUUID('all', { message: 'challengeId must be a UUID' })
  challengeId?: string;

  @ApiPropertyOptional({ example: '042917', description: 'Код из письма' })
  @ValidateIf(
    (o: ConfirmEmailChangeDto) => o.code !== undefined || o.token === undefined,
  )
  // Строка, а не число: у кода бывают ведущие нули.
  @Matches(/^\d{6}$/, { message: 'code must be exactly 6 digits' })
  code?: string;

  @ApiPropertyOptional({ description: 'Токен из фрагмента ссылки: id.secret' })
  @ValidateIf(
    (o: ConfirmEmailChangeDto) =>
      o.token !== undefined ||
      (o.challengeId === undefined && o.code === undefined),
  )
  @IsString({ message: 'token must be a string' })
  @Matches(MAGIC_LINK_TOKEN_PATTERN, { message: 'token has invalid format' })
  token?: string;
}

/** Разобранный вход confirm: способ должен совпасть со способом challenge. */
export interface EmailChangeConfirmation {
  method: ConfirmationMethod;
  challengeId: string;
  secret: string;
}

export function toEmailChangeConfirmation(
  dto: ConfirmEmailChangeDto,
): EmailChangeConfirmation {
  if (dto.token !== undefined) {
    if (dto.challengeId !== undefined || dto.code !== undefined) {
      throw new BadRequestException([
        'send either token or challengeId with code, not both',
      ]);
    }
    const [, challengeId, secret] = MAGIC_LINK_TOKEN_PATTERN.exec(dto.token)!;
    return {
      method: ConfirmationMethod.MagicLink,
      challengeId: challengeId.toLowerCase(),
      secret,
    };
  }
  return {
    method: ConfirmationMethod.Otp,
    challengeId: dto.challengeId!.toLowerCase(),
    secret: dto.code!,
  };
}

/** Ответ 202 (и тело 503 при сбое SMTP — без `expiresInSeconds`). */
export class EmailChangeAcceptedResponse {
  @ApiProperty({ example: true })
  confirmationRequired!: true;

  @ApiProperty({ enum: ConfirmationMethod })
  method!: ConfirmationMethod;

  @ApiProperty({ format: 'uuid' })
  challengeId!: string;

  @ApiProperty({ example: 600 })
  expiresInSeconds!: number;

  @ApiProperty({ example: 60 })
  resendAfterSeconds!: number;
}
