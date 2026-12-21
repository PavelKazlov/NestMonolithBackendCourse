import { Injectable } from '@nestjs/common';

import { ConfigService } from '@/core/config/config.service';
import {
  generateOtp,
  generateToken,
  hmacSha256,
  safeEqual,
} from '@/core/crypto/crypto.util';
import { ConfirmationMethod } from '@/modules/auth/registration/registration-challenge.entity';
import {
  EMAIL_CHANGE_MAGIC_LINK_SECRET_BYTES,
  EMAIL_CHANGE_OTP_DIGITS,
} from './email-change.constants';

/**
 * Секреты смены email: генерация и HMAC (спека 1.5, «Email challenge»).
 *
 * Как во входе (1.2), в БД лежит только HMAC-SHA256, а не сам код:
 * - обычный SHA-256 от 6 цифр перебирается за доли секунды (всего миллион
 *   вариантов), а HMAC без ключа не посчитать — ключ в конфигурации, не в БД;
 * - ключ ОТДЕЛЬНЫЙ: `EMAIL_CHANGE_HMAC_KEY` (спека: «ключ JWT, регистрационный
 *   ключ, ключ login challenge и ключ смены email не объединяются»);
 * - в данные HMAC входят способ и `challengeId`: одинаковые коды у разных
 *   challenge дают разные хеши, а префикс `email_change:` разделяет домены.
 */
@Injectable()
export class EmailChangeSecrets {
  private readonly key: string;

  constructor(config: ConfigService) {
    this.key = config.get('EMAIL_CHANGE_HMAC_KEY');
  }

  /** OTP — ровно 6 цифр; magic link — 32 случайных байта в base64url. */
  generate(method: ConfirmationMethod): string {
    return method === ConfirmationMethod.Otp
      ? generateOtp(EMAIL_CHANGE_OTP_DIGITS)
      : generateToken(EMAIL_CHANGE_MAGIC_LINK_SECRET_BYTES);
  }

  hash(
    method: ConfirmationMethod,
    challengeId: string,
    secret: string,
  ): Buffer {
    return hmacSha256(
      this.key,
      `email_change:${method}:${challengeId}:${secret}`,
    );
  }

  /** Сравнение за постоянное время (`timingSafeEqual`). */
  matches(
    method: ConfirmationMethod,
    challengeId: string,
    secret: string,
    stored: Buffer,
  ): boolean {
    return safeEqual(this.hash(method, challengeId, secret), stored);
  }
}
