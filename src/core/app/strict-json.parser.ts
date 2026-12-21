import { HttpStatus } from '@nestjs/common';
import type { FastifyInstance } from 'fastify';
import secureJsonParse from 'secure-json-parse';

import { AppException } from '@/core/errors/app.exception';

/**
 * Первый повторяющийся ключ объекта в УЖЕ ВАЛИДНОМ JSON-тексте или `null`.
 *
 * `JSON.parse('{"a":1,"a":2}')` молча оставляет последнее значение. Для
 * PATCH это опасно (спека 1.5, 1.3.1: «повтор ключа в JSON — 400»): прокси,
 * WAF или журнал может прочитать первое значение, а приложение — второе,
 * и проверка увидит не то, что запишется. Встроенный парсер повторов не
 * сообщает, поэтому проходим текст сами.
 *
 * Как работает обход. Вызывается только после успешного `JSON.parse`, то
 * есть синтаксис уже верный, и достаточно следить за тремя вещами:
 * - стек вложенности: для объекта — множество уже встреченных ключей, для
 *   массива — `null`;
 * - ждём ли сейчас ключ (после `{` и после `,` внутри объекта);
 * - строки пропускаем целиком с учётом `\"`, чтобы `{` или `,` внутри
 *   строки не сбили счёт. Ключ декодируем через `JSON.parse` строкового
 *   литерала: `"a"` и `"a"` — один и тот же ключ.
 */
export function findDuplicateKey(text: string): string | null {
  const stack: (Set<string> | null)[] = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '"') {
      let end = i + 1;
      while (text[end] !== '"') end += text[end] === '\\' ? 2 : 1;
      if (expectKey) {
        const key = JSON.parse(text.slice(i, end + 1)) as string;
        const keys = stack[stack.length - 1]!;
        if (keys.has(key)) return key;
        keys.add(key);
        expectKey = false;
      }
      i = end;
    } else if (ch === '{') {
      stack.push(new Set());
      expectKey = true;
    } else if (ch === '[') {
      stack.push(null);
    } else if (ch === '}' || ch === ']') {
      stack.pop();
      expectKey = false;
    } else if (ch === ',') {
      expectKey = stack[stack.length - 1] instanceof Set;
    }
  }
  return null;
}

const invalidJson = (message: string) =>
  new AppException(HttpStatus.BAD_REQUEST, 'invalid_json', message);

/**
 * Заменяет парсер `application/json` Fastify на строгий (задание 1.5):
 * - синтаксис и защита от prototype poisoning — как у Fastify по умолчанию
 *   (`secure-json-parse`: тело с `__proto__` или `constructor.prototype`
 *   отклоняется, а не «чистится»);
 * - плюс повторяющиеся ключи на любом уровне вложенности → 400.
 *
 * Для всего приложения, а не только PATCH: двусмысленное тело опасно
 * в любом изменяющем запросе.
 *
 * Ошибки — `AppException`, поэтому их оформляет общий фильтр в формате
 * `{ code: 'invalid_json', message, requestId }`. Само тело в ответ и
 * журнал не попадает (в нём может быть пароль).
 */
export function registerStrictJsonParser(instance: FastifyInstance): void {
  instance.removeContentTypeParser('application/json');
  instance.addContentTypeParser(
    'application/json',
    { parseAs: 'string' },
    (_request, body, done) => {
      const text = body as string;
      if (text.trim() === '') {
        done(invalidJson('Body must not be empty JSON'), undefined);
        return;
      }
      let parsed: unknown;
      try {
        parsed = secureJsonParse.parse(text, undefined, {
          protoAction: 'error',
          constructorAction: 'error',
        });
      } catch {
        done(invalidJson('Body is not valid JSON'), undefined);
        return;
      }
      const duplicate = findDuplicateKey(text);
      if (duplicate !== null) {
        done(invalidJson('Body contains a duplicate key'), undefined);
        return;
      }
      done(null, parsed);
    },
  );
}
