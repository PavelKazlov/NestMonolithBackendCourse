import { ExecutionContext } from '@nestjs/common';

/**
 * Вспомогательные функции лимитов профиля (спека 1.4, раздел 1.6).
 *
 * Лимиты подключает `AppThrottlerGuard` на контроллере, а он выполняется
 * ПОСЛЕ глобального `AuthorizationGuard`. Значит, к этому моменту в запросе
 * уже есть `auth.userId` — id из проверенного access JWT.
 *
 * Тип запроса описан структурно (`{ auth?: ... }`), без импорта из
 * modules/auth: core не должен зависеть от фиче-модулей.
 */
interface ProfileRequest {
  auth?: { userId?: string };
  params?: { userId?: string };
  ip?: string;
}

/**
 * Трекер — «кого считаем»: пользователь из сессии. Запасной вариант
 * (IP) на случай, если лимит повесят на маршрут без сессии: лучше
 * ограничить по IP, чем не ограничить вовсе.
 */
export function actorTracker(request: Record<string, unknown>): string {
  const req = request as ProfileRequest;
  return req.auth?.userId ? `user:${req.auth.userId}` : `ip:${req.ip}`;
}

/**
 * Ключ счётчика: имя лимита + трекер, без имени маршрута. Поэтому профиль
 * и фото расходуют один бюджет. Стандартный ключ библиотеки включает
 * класс и метод — у каждого маршрута был бы свой счётчик.
 */
export function sharedKey(
  _context: ExecutionContext,
  tracker: string,
  throttlerName: string,
): string {
  return `${throttlerName}:${tracker}`;
}

/**
 * Свой ли профиль запрошен: `userId` из пути строго равен id из сессии —
 * то же сравнение без преобразований, что в `ProfileService`.
 */
export function isOwnProfileRequest(context: ExecutionContext): boolean {
  const req = context.switchToHttp().getRequest<ProfileRequest>();
  return (
    req.auth?.userId !== undefined && req.params?.userId === req.auth.userId
  );
}
