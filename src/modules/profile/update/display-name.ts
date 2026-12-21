import { DISPLAY_NAME_MAX_LENGTH } from '@/modules/users/user.entity';

/**
 * Управляющие символы C0 (U+0000–U+001F) и C1 (U+007F–U+009F): перевод
 * строки, табуляция, «невидимые» коды терминала. В имени они ломают вывод
 * и журналы, поэтому запрещены (спека 1.5, 1.3.1). Тот же диапазон держит
 * CHECK `CHK_users_display_name` в БД.
 */
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F]/u;

/**
 * Нормализация `displayName` (спека 1.5, 1.3.1): сначала обрезка, потом NFC.
 *
 * - `trim()` в JavaScript убирает Unicode whitespace по стандарту ECMAScript
 *   (категория Zs: неразрывный пробел U+00A0, U+3000 и т.д., плюс переводы
 *   строк и U+FEFF), а не только ASCII-пробел. Внутренние пробелы остаются.
 * - `normalize('NFC')` приводит канонически эквивалентные записи к одной:
 *   «é» как одна кодовая точка U+00E9 и как «e» + U+0301 станут одинаковыми.
 *   Без этого два визуально одинаковых имени хранились бы разными байтами.
 *   NFC не транслитерирует и не защищает от XSS: экранирование — задача вывода.
 *
 * Не строка (null, число) возвращается как есть: решит валидатор.
 */
export function normalizeDisplayName(value: unknown): unknown {
  return typeof value === 'string' ? value.trim().normalize('NFC') : value;
}

/**
 * Почему нормализованное имя недопустимо, или `null`, если всё в порядке.
 *
 * Длина — в КОДОВЫХ ТОЧКАХ (`[...value].length`), а не в `value.length`:
 * в JS `length` считает единицы UTF-16, и эмодзи «😀» (одна кодовая
 * точка, суррогатная пара) дал бы 2. PostgreSQL `char_length` считает
 * кодовые точки — правила приложения и БД совпадают.
 */
export function displayNameProblem(value: string): string | null {
  const length = [...value].length;
  if (length < 1) return 'displayName must not be empty after trimming';
  if (length > DISPLAY_NAME_MAX_LENGTH) {
    return `displayName must be at most ${DISPLAY_NAME_MAX_LENGTH} characters`;
  }
  if (CONTROL_CHARS.test(value)) {
    return 'displayName must not contain control characters';
  }
  return null;
}
