import { UserStatus } from '@/modules/users/user.entity';
import type { UserProfileRow } from '@/modules/users/users.service';

/**
 * Каноническое безопасное представление пользователя (спека 1.4, 1.3.3).
 *
 * Ровно семь полей — одинаково для своего, чужого и административного
 * просмотра. Поля не добавляются «для админа» по имени роли.
 */
export interface SafeProfile {
  id: string;
  email: string;
  displayName: string | null;
  photoUrl: string | null;
  status: UserStatus;
  createdAt: string;
  updatedAt: string;
}

/**
 * Статусы, при которых фото не отдаётся, даже если ключ ещё в строке:
 * `deleting` — удаление принято, worker может уже стереть объект;
 * `deleted` — данные анонимизированы (спека 1.4, раздел 1.1).
 */
const PHOTO_HIDDEN_STATUSES: ReadonlySet<UserStatus> = new Set([
  UserStatus.Deleting,
  UserStatus.Deleted,
]);

/** Можно ли отдавать фото пользователя с таким статусом и ключом. */
export function hasVisiblePhoto(
  status: UserStatus,
  photoKey: string | null,
): photoKey is string {
  return photoKey !== null && !PHOTO_HIDDEN_STATUSES.has(status);
}

/**
 * Адрес защищённой операции фотографии. В нём только `id` — ни ключа
 * объекта, ни бакета, ни пути на диске. Знание адреса ничего не открывает:
 * операция повторяет проверки профиля.
 *
 * `encodeURIComponent` — на случай, если формат id когда-нибудь расширится:
 * в URL не должно попасть ничего, что поменяет его структуру.
 */
export function photoUrlFor(baseUrl: string, userId: string): string {
  return `${baseUrl}/users/${encodeURIComponent(userId)}/photo`;
}

/**
 * Проектор строки `users` в safe profile — РАЗРЕШАЮЩИЙ список
 * (спека 1.4, «Безопасное представление и default-deny»).
 *
 * Каждое поле ответа названо явно. Никаких `...row`, `Object.assign`
 * и сериализации сущности: если завтра в `users` добавят колонку
 * (или запрос по ошибке выберет лишнее), в ответ она не попадёт, пока её
 * осознанно не впишут сюда. Список исключений («всё, кроме passwordHash»)
 * так не умеет: новое внутреннее поле утекло бы молча.
 *
 * Даты — `toISOString()`: UTC в формате RFC 3339 (`2026-12-21T10:00:00.000Z`).
 */
export function toSafeProfile(
  row: UserProfileRow,
  baseUrl: string,
): SafeProfile {
  return {
    id: row.id,
    email: row.email,
    displayName: row.displayName,
    photoUrl: hasVisiblePhoto(row.status, row.photoKey)
      ? photoUrlFor(baseUrl, row.id)
      : null,
    status: row.status,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}
