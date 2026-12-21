import { Injectable } from '@nestjs/common';
import { Interval } from '@nestjs/schedule';

import {
  EMAIL_CHANGE_MAIL_LIMIT,
  EMAIL_CHANGE_MAIL_WINDOW_SECONDS,
} from './email-change.constants';

interface MailWindow {
  count: number;
  /** Когда окно закрывается (мс с эпохи). */
  resetAt: number;
}

/**
 * Лимит «не более 5 писем смены email на пользователя за час» (спека 1.5,
 * раздел 1.6). Считаются именно ПИСЬМА, а не запросы (решение по 1.5):
 *
 * - `check` — до транзакции: исчерпан лимит → 429, challenge не создаётся;
 * - `record` — после COMMIT, перед отправкой: письмо реально уходит в SMTP.
 *   Запросы, отклонённые паузой 60 секунд, валидацией или конфликтом, бюджет
 *   не тратят. Сбой SMTP считается: попытка отправки была, а «бесплатные»
 *   повторы при лежащем SMTP не нужны.
 *
 * Почему не @nestjs/throttler: он считает запросы в guard, до того как
 * известно, будет ли письмо (тот же довод, что у LoginFailureLimiter в 1.2).
 *
 * Фиксированное окно: первое письмо открывает окно на час. Хранилище —
 * память процесса; при нескольких экземплярах нужен общий (Redis), иначе
 * лимит умножится на число экземпляров.
 */
@Injectable()
export class EmailChangeMailLimiter {
  private readonly windows = new Map<string, MailWindow>();

  /** Сколько секунд ждать, если лимит исчерпан; иначе `null`. */
  check(userId: string, now = Date.now()): number | null {
    const window = this.windows.get(userId);
    if (!window || window.resetAt <= now) return null;
    if (window.count < EMAIL_CHANGE_MAIL_LIMIT) return null;
    return Math.max(1, Math.ceil((window.resetAt - now) / 1000));
  }

  record(userId: string, now = Date.now()): void {
    const window = this.windows.get(userId);
    if (!window || window.resetAt <= now) {
      this.windows.set(userId, {
        count: 1,
        resetAt: now + EMAIL_CHANGE_MAIL_WINDOW_SECONDS * 1000,
      });
      return;
    }
    window.count += 1;
  }

  /** Раз в минуту выбрасываем закрытые окна, чтобы Map не росла без предела. */
  @Interval(60_000)
  prune(now = Date.now()): void {
    for (const [key, window] of this.windows) {
      if (window.resetAt <= now) this.windows.delete(key);
    }
  }
}
