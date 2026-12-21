import { Injectable, PipeTransform } from '@nestjs/common';

import { invalidUserIdError } from './profile.errors';

/**
 * Формат `userId` в пути (спека 1.4, 1.3.1): от 1 до 128 ASCII-символов,
 * буквы, цифры, `_` и `-`.
 *
 * Формат шире, чем UUID: контракт не обещает, что id всегда будут UUID.
 */
export const USER_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * Канонический UUID, как его хранит и отдаёт PostgreSQL: в нижнем регистре.
 * Только такой id может совпасть со строкой `users` (см. `ProfileService`).
 */
export const CANONICAL_UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Pipe проверяет формат и возвращает значение БЕЗ преобразования: ни trim,
 * ни toLowerCase. Спека: id «сравнивается с проверенным actorUserId без
 * преобразования» — `ABC` и `abc` разные id.
 *
 * Где он стоит в цепочке. Pipes в Nest выполняются ПОСЛЕ guard'ов, поэтому
 * фактический порядок: 401 → 403 `users@read` → 400 → 403 `users@read_any`
 * → 404. Спека ставит формат первым шагом, но в проекте с 1.3 действует
 * правило «до допуска ни валидация, ни обработчик не выполняются»; формат
 * id не секрет, так что перестановка ничего не раскрывает (решение
 * согласовано, см. docs/tasks/1.4-user-profile.md).
 */
@Injectable()
export class ParseUserIdPipe implements PipeTransform<string, string> {
  transform(value: string): string {
    if (typeof value !== 'string' || !USER_ID_PATTERN.test(value)) {
      throw invalidUserIdError();
    }
    return value;
  }
}
