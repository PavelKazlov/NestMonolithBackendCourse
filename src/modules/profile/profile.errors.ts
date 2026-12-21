import { HttpStatus } from '@nestjs/common';

import { AppException } from '@/core/errors/app.exception';

/**
 * Ошибки просмотра профиля (спека 1.4, раздел 1.4). Коды машиночитаемые.
 *
 * 401 и 403 здесь не объявлены: их дают глобальный `AuthorizationGuard`
 * (`invalid_session`, `permission_denied` за `users@read`) и `ProfileAccess`
 * (`permission_denied` за `users@read_any`) — общими кодами 1.3.
 */

/** 400: `userId` не соответствует формату. */
export const invalidUserIdError = () =>
  new AppException(
    HttpStatus.BAD_REQUEST,
    'invalid_user_id',
    'userId must be 1-128 characters: letters, digits, "_" or "-"',
  );

/** 404 после всех проверок прав: такого пользователя нет. */
export const userNotFoundError = () =>
  new AppException(HttpStatus.NOT_FOUND, 'user_not_found', 'User not found');

/**
 * 404: фото не задано, или статус `deleting`/`deleted`. Хранилище в этом
 * случае не вызывается вовсе.
 */
export const photoNotFoundError = () =>
  new AppException(HttpStatus.NOT_FOUND, 'photo_not_found', 'Photo not found');

/**
 * 503: хранилище не ответило, или ключ в строке есть, а объекта нет
 * (рассогласование — это сбой, а не «фото не задано»). Что именно
 * случилось, клиенту не сообщаем: это в журнале.
 */
export const photoUnavailableError = () =>
  new AppException(
    HttpStatus.SERVICE_UNAVAILABLE,
    'photo_unavailable',
    'Photo is temporarily unavailable',
  );

// ───────────────────── изменение профиля (1.5) ─────────────────────

/**
 * 409: цель в состоянии, которое редактирование не трогает. `pending`
 * завершает регистрация, `deleting`/`deleted` принадлежат удалению (1.6).
 */
export const userStateConflictError = () =>
  new AppException(
    HttpStatus.CONFLICT,
    'user_state_conflict',
    'User in this state cannot be edited',
  );

/** 409 при инициации: новый адрес совпадает с текущим. */
export const emailUnchangedError = () =>
  new AppException(
    HttpStatus.CONFLICT,
    'email_unchanged',
    'New email is the same as the current one',
  );

/**
 * 400: challenge не найден, заменён, уже подтверждён, просрочен, погашен
 * как `user_inactive`, или секрет неверный. Один ответ на все случаи: по
 * разнице ответов нельзя изучать чужие challenge (различаем только в журнале).
 */
export const emailChangeInvalidError = () =>
  new AppException(
    HttpStatus.BAD_REQUEST,
    'confirmation_invalid',
    'Email change confirmation is invalid or expired',
  );

/** 429: пятый неверный OTP уже погасил challenge. */
export const emailChangeAttemptsExhaustedError = () =>
  new AppException(
    HttpStatus.TOO_MANY_REQUESTS,
    'attempts_exhausted',
    'Too many invalid codes, start a new email change',
  );

/**
 * 409: challenge погашен решением, которое важнее письма: администратор
 * сменил email напрямую (`admin_override`).
 */
export const emailChangeOverriddenError = () =>
  new AppException(
    HttpStatus.CONFLICT,
    'email_change_overridden',
    'Email was changed by an administrator',
  );

/** 429: письмо отправлялось меньше 60 секунд назад. */
export const emailChangeTooSoonError = (retryAfterSeconds: number) =>
  new AppException(
    HttpStatus.TOO_MANY_REQUESTS,
    'resend_too_soon',
    'Confirmation email was sent recently, try again later',
    { retryAfterSeconds },
  );

/** 429: исчерпан лимит 5 писем в час (спека 1.6). */
export const emailChangeMailLimitError = (retryAfterSeconds: number) =>
  new AppException(
    HttpStatus.TOO_MANY_REQUESTS,
    'rate_limited',
    'Too many confirmation emails, try again later',
    { retryAfterSeconds },
  );

/** 400: тело multipart не то: не multipart, не одна часть `file`, лишние поля. */
export const invalidMultipartError = (message: string) =>
  new AppException(HttpStatus.BAD_REQUEST, 'invalid_multipart', message);

/** 413: файл больше 5 МиБ. Чтение остановлено на лимите. */
export const fileTooLargeError = () =>
  new AppException(
    HttpStatus.PAYLOAD_TOO_LARGE,
    'file_too_large',
    'File must be at most 5 MiB',
  );

/** 415: контейнер не JPEG/PNG/WebP или заявленный MIME не совпал с байтами. */
export const unsupportedMediaTypeError = () =>
  new AppException(
    HttpStatus.UNSUPPORTED_MEDIA_TYPE,
    'unsupported_media_type',
    'Only JPEG, PNG and WebP images are accepted',
  );

/**
 * 400: изображение повреждено, анимировано, вне размеров 64–4096 или не
 * уложилось в итоговые 2 МиБ. Текст причины безопасен: он о картинке
 * клиента, а не о сервере.
 */
export const invalidImageError = (message: string) =>
  new AppException(HttpStatus.BAD_REQUEST, 'invalid_image', message);

/**
 * 503: хранилище не приняло объект. Профиль не изменился, запрос можно
 * повторить (спека 1.5, 1.3.4).
 */
export const photoStorageUnavailableError = () =>
  new AppException(
    HttpStatus.SERVICE_UNAVAILABLE,
    'photo_storage_unavailable',
    'Photo storage is temporarily unavailable',
  );
