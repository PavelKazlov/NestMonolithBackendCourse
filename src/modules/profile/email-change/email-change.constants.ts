/**
 * Числа из контракта 1.5 (раздел 1.3.2–1.3.3 и 1.6). Это часть API, а не
 * настройка: клиент получает `expiresInSeconds: 600` и `resendAfterSeconds: 60`
 * и строит на них таймеры. Совпадают с 1.2, но константы свои: изменение
 * одной спеки не должно молча менять другую.
 */

/** TTL challenge: 10 минут от `last_sent_at`. */
export const EMAIL_CHANGE_TTL_SECONDS = 600;

/** Новое письмо (инициация или resend) не чаще раза в 60 секунд. */
export const EMAIL_CHANGE_RESEND_COOLDOWN_SECONDS = 60;

/** Лимит вводов OTP. Пятый ввод ещё проверяется; пятый неверный гасит challenge. */
export const EMAIL_CHANGE_MAX_OTP_ATTEMPTS = 5;

/** Длина OTP. */
export const EMAIL_CHANGE_OTP_DIGITS = 6;

/** Случайная часть magic link: 32 байта до base64url (43 символа). */
export const EMAIL_CHANGE_MAGIC_LINK_SECRET_BYTES = 32;

/** Спека 1.6: «не более 5 писем на пользователя за час». */
export const EMAIL_CHANGE_MAIL_LIMIT = 5;
export const EMAIL_CHANGE_MAIL_WINDOW_SECONDS = 3600;
