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
