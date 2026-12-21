import Joi from 'joi';

import { Config } from './config.types';

/** Заглушка ключа из `.env.example`. С ней приложение не стартует. */
export const CHALLENGE_HMAC_KEY_PLACEHOLDER =
  'change-me-to-a-random-string-of-at-least-32-chars';

/**
 * Заглушки ключей задания 1.2 из `.env.example`. У каждого ключа своя строка:
 * так сообщение Joi сразу показывает, какой именно ключ забыли заменить.
 */
export const SECRET_PLACEHOLDERS = {
  JWT_ACCESS_SECRET: 'change-me-jwt-access-secret-of-at-least-32-chars',
  JWT_REFRESH_SECRET: 'change-me-jwt-refresh-secret-of-at-least-32-chars',
  LOGIN_CHALLENGE_HMAC_KEY:
    'change-me-login-challenge-key-of-at-least-32-chars',
  AUDIT_HMAC_KEY: 'change-me-audit-hmac-key-of-at-least-32-chars',
  // 1.5: ключ HMAC для OTP и magic link смены email.
  EMAIL_CHANGE_HMAC_KEY: 'change-me-email-change-key-of-at-least-32-chars',
} as const;

/**
 * Заглушки ключей доступа к S3 (1.5). Отдельно от `SECRET_PLACEHOLDERS`:
 * те ключи обязательны всегда, а эти — только при `PHOTO_STORAGE_DRIVER=s3`.
 */
export const S3_PLACEHOLDERS = {
  S3_ACCESS_KEY_ID: 'change-me-s3-access-key',
  S3_SECRET_ACCESS_KEY: 'change-me-s3-secret-key-of-at-least-32-chars',
} as const;

/** Все заглушки сразу: ни один ключ не может быть равен чужой заглушке. */
const ALL_PLACEHOLDERS = [
  CHALLENGE_HMAC_KEY_PLACEHOLDER,
  ...Object.values(SECRET_PLACEHOLDERS),
  ...Object.values(S3_PLACEHOLDERS),
];

/** Ключ S3 нужен только при драйвере `s3`; при `local` он не проверяется. */
function whenS3(schema: Joi.StringSchema): Joi.AlternativesSchema {
  return Joi.when('PHOTO_STORAGE_DRIVER', {
    is: 's3',
    then: schema.required(),
    otherwise: Joi.any().strip(),
  });
}

/**
 * Секретный ключ (спека 1.2, раздел 1.1):
 * - обязателен и без значения по умолчанию: «тестовое значение, случайный ключ
 *   на каждый запуск ... запрещены»;
 * - не короче 32 БАЙТ. Второй аргумент `min(32, 'utf8')` заставляет Joi считать
 *   байты, а не символы (кириллическая буква — 2 байта в UTF-8);
 * - не равен заглушке из `.env.example`;
 * - не равен ни одному из уже объявленных ключей (`Joi.ref`). Спека: «общий ключ
 *   для access, refresh и email challenge запрещён». Если ключи совпадут, утечка
 *   одного раскроет все сразу, а access и refresh станут взаимозаменяемы по подписи.
 */
function secretKey(...distinctFrom: string[]): Joi.StringSchema {
  return Joi.string()
    .min(32, 'utf8')
    .invalid(...ALL_PLACEHOLDERS, ...distinctFrom.map((key) => Joi.ref(key)))
    .required();
}

/**
 * Список доверенных frontend-origin через запятую:
 *   TRUSTED_ORIGINS=http://localhost:5174,https://app.example.com
 *
 * Каждый элемент должен быть именно origin: схема + хост + порт, без пути,
 * query и завершающего `/`. Origin сравнивается со значением заголовка `Origin`
 * ПОСИМВОЛЬНО (спека: «точный origin»), и `https://app.example.com/` с косой
 * чертой не совпал бы никогда. Лучше упасть при старте, чем молча не пускать фронт.
 */
function parseOrigins(value: string): string[] {
  const origins = value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  for (const origin of origins) {
    if (!isExactOrigin(origin)) {
      throw new Error(`"${origin}" is not an origin (scheme://host[:port])`);
    }
  }
  return origins;
}

/** Строка — это ровно origin (`new URL(x).origin === x`), без пути и `/` в конце. */
export function isExactOrigin(value: string): boolean {
  try {
    const url = new URL(value);
    return (
      (url.protocol === 'http:' || url.protocol === 'https:') &&
      url.origin === value
    );
  } catch {
    return false;
  }
}

/**
 * Внешний адрес API для `photoUrl` (спека 1.4, раздел 1.1: «PUBLIC_API_BASE_URL
 * задаёт HTTPS-адрес»).
 *
 * - В production — только `https:`: `photoUrl` ведёт на защищённую операцию,
 *   и по http браузер не отправил бы Secure-cookie, а посредник увидел бы ответ.
 *   В development и test допускаем `http:`, иначе локальный
 *   `http://localhost:3007` не прошёл бы проверку.
 * - Без query и `#фрагмента`: к адресу дописывается путь, и `?x=1` оказался бы
 *   в середине URL.
 * - Путь допустим (`https://example.test/api`), завершающий `/` срезаем, чтобы
 *   не получить `//users`.
 */
export function parsePublicApiBaseUrl(
  value: string,
  nodeEnv: string | undefined,
): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error('must be an absolute URL');
  }
  const allowed = nodeEnv === 'production' ? ['https:'] : ['https:', 'http:'];
  if (!allowed.includes(url.protocol)) {
    throw new Error(`must use ${allowed.join(' or ')}`);
  }
  if (url.search || url.hash || url.username || url.password) {
    throw new Error('must not contain query, fragment or credentials');
  }
  return `${url.origin}${url.pathname}`.replace(/\/+$/, '');
}

/**
 * Joi-схема переменных окружения.
 *
 * `@nestjs/config` прогоняет `process.env` через эту схему при старте:
 * - обязательная переменная отсутствует → приложение падает сразу с понятной
 *   ошибкой (лучше упасть при деплое, чем на первом запросе пользователя);
 * - `.default(...)` подставляет значение, если переменная не задана;
 * - Joi приводит типы: строка "5432" из env становится числом 5432.
 */
export const configValidationSchema = Joi.object<Config>({
  PORT: Joi.number().port().required(),
  NODE_ENV: Joi.string().valid('development', 'production', 'test').required(),

  /**
   * Cookie secret
   */
  COOKIE_SECRET: Joi.string().required(),

  /**
   * Logging & API docs
   */
  LOG_LEVEL: Joi.string()
    .valid('fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent')
    .optional()
    .default('info'),
  // По умолчанию документация включена везде, кроме production.
  SWAGGER_ENABLED: Joi.boolean()
    .optional()
    .when('NODE_ENV', {
      is: 'production',
      then: Joi.boolean().default(false),
      otherwise: Joi.boolean().default(true),
    }),

  /**
   * Health check options
   */
  HEALTH_CHECK_ENABLED: Joi.boolean().optional().default(false),

  /**
   * Throttler options
   */
  THROTTLE_GLOBAL_TTL: Joi.number().optional().default(10000),
  THROTTLE_GLOBAL_LIMIT: Joi.number().optional().default(10),

  /**
   * PostgreSQL database options
   */
  POSTGRES_HOST: Joi.string().hostname().required(),
  POSTGRES_PORT: Joi.number().port().required(),
  POSTGRES_USER: Joi.string().required(),
  POSTGRES_PASSWORD: Joi.string().required(),
  POSTGRES_DB: Joi.string().required(),
  POSTGRES_SYNCHRONIZE: Joi.boolean().optional().default(false),
  POSTGRES_LOGGING: Joi.boolean().optional().default(false),
  POSTGRES_MIGRATIONS_RUN: Joi.boolean().optional().default(false),

  /**
   * Mail (SMTP) options
   */
  SMTP_HOST: Joi.string().hostname().required(),
  SMTP_PORT: Joi.number().port().required(),
  SMTP_SECURE: Joi.boolean().optional().default(false),
  // Пустая строка в .env означает «без авторизации на SMTP» (как у Mailpit).
  SMTP_USER: Joi.string().allow('').optional(),
  SMTP_PASSWORD: Joi.string().allow('').optional(),
  SMTP_FROM: Joi.string().required(),

  /**
   * Ключ HMAC для секретов из писем.
   * Обязателен и без значения по умолчанию: ключ «по умолчанию» оказался бы
   * в git, и любой, кто читал репозиторий, мог бы посчитать HMAC сам.
   * Минимум 32 символа: ключ HMAC-SHA256 должен быть не короче его выхода
   * (32 байта). Сгенерировать: `openssl rand -base64 48`.
   * Значение-заглушку из `.env.example` отвергаем: иначе `cp .env.example .env`
   * тихо запустил бы приложение с ключом, который знает весь интернет.
   */
  CHALLENGE_HMAC_KEY: Joi.string()
    .min(32)
    .invalid(CHALLENGE_HMAC_KEY_PLACEHOLDER)
    .required(),

  /**
   * Authentication (задание 1.2): ключи.
   * Четыре разных ключа — четыре разных «домена» ответственности. Утечка
   * одного не даёт подделать артефакты другого.
   */
  JWT_ACCESS_SECRET: secretKey('CHALLENGE_HMAC_KEY'),
  JWT_REFRESH_SECRET: secretKey('CHALLENGE_HMAC_KEY', 'JWT_ACCESS_SECRET'),
  LOGIN_CHALLENGE_HMAC_KEY: secretKey(
    'CHALLENGE_HMAC_KEY',
    'JWT_ACCESS_SECRET',
    'JWT_REFRESH_SECRET',
  ),
  AUDIT_HMAC_KEY: secretKey(
    'CHALLENGE_HMAC_KEY',
    'JWT_ACCESS_SECRET',
    'JWT_REFRESH_SECRET',
    'LOGIN_CHALLENGE_HMAC_KEY',
  ),
  // 1.5, раздел 1.1: «EMAIL_CHANGE_HMAC_KEY содержит отдельное случайное
  // значение длиной не менее 32 байт ... Ключ JWT, регистрационный ключ, ключ
  // login challenge и ключ смены email не объединяются». Без ключа приложение
  // не стартует, а значит, и readiness не проходит.
  EMAIL_CHANGE_HMAC_KEY: secretKey(
    'CHALLENGE_HMAC_KEY',
    'JWT_ACCESS_SECRET',
    'JWT_REFRESH_SECRET',
    'LOGIN_CHALLENGE_HMAC_KEY',
    'AUDIT_HMAC_KEY',
  ),
  // «JWT_ISSUER и JWT_AUDIENCE обязательны и одинаково используются при выпуске
  // и проверке» (спека 1.2, раздел 1.1).
  JWT_ISSUER: Joi.string().required(),
  JWT_AUDIENCE: Joi.string().required(),

  /**
   * Authentication (задание 1.2): подтверждение входа через email.
   * По умолчанию выключено: правильный пароль сразу даёт cookies.
   */
  LOGIN_EMAIL_CONFIRMATION_ENABLED: Joi.boolean().optional().default(false),
  LOGIN_EMAIL_CONFIRMATION_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .optional()
    .default('otp'),
  LOGIN_CONFIRM_URL: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .optional()
    .default('http://localhost:5174/login/confirm'),

  /**
   * Authentication (задание 1.2): origin, cookies, CORS и CSRF.
   */
  // Собственный публичный origin API (страница и API на одном origin — режим
  // по умолчанию в спеке). POST с таким Origin — same-origin, CSRF-заголовок не нужен.
  APP_ORIGIN: Joi.string()
    .custom((value: string) => {
      if (!isExactOrigin(value)) throw new Error('must be an exact origin');
      return value;
    })
    .required(),
  // Другие доверенные frontend-origin. Пусто — только APP_ORIGIN.
  TRUSTED_ORIGINS: Joi.string().empty('').custom(parseOrigins).default([]),
  // `strict` — frontend на том же site (по умолчанию в спеке).
  // `none` — frontend на другом site: без этого браузер не отправит cookie
  // в cross-site запросе. `None` браузер принимает только вместе с `Secure`.
  AUTH_COOKIE_SAME_SITE: Joi.string()
    .valid('strict', 'none')
    .optional()
    .default('strict'),

  /**
   * Authentication (задание 1.2): rate limit. Значения по умолчанию — из спеки
   * (раздел 1.6): 30 запросов с IP за минуту на login и на refresh. В env они
   * вынесены только ради тестов: `.env.test` поднимает порог, чтобы десятки
   * e2e-входов с одного 127.0.0.1 не упирались в лимит. Сам лимит проверяет
   * отдельный e2e-файл с порогом из спеки.
   */
  LOGIN_RATE_LIMIT: Joi.number().integer().min(1).optional().default(30),
  LOGIN_RATE_TTL: Joi.number().integer().min(1).optional().default(60000),
  REFRESH_RATE_LIMIT: Joi.number().integer().min(1).optional().default(30),
  REFRESH_RATE_TTL: Joi.number().integer().min(1).optional().default(60000),

  /**
   * RBAC (задание 1.1)
   */
  // Существующий пользователь, которому начальная загрузка RBAC назначит роль
  // `admin`. Нужен один раз: при первом старте с пустой конфигурацией RBAC.
  // Не задан → загрузка не выполняется (в лог пишется ошибка): роли без
  // администратора создавать нельзя, иначе `rbac@manage` не получит никто
  // и исправить это через API будет невозможно.
  RBAC_BOOTSTRAP_ADMIN_USER_ID: Joi.string()
    .empty('')
    .guid({ separator: '-' })
    .optional(),

  /**
   * Профиль пользователя (задание 1.4)
   */
  // Обязателен и без значения по умолчанию: «угаданный» адрес дал бы
  // в профиле ссылку на чужой хост.
  PUBLIC_API_BASE_URL: Joi.string()
    .custom((value: string, helpers) =>
      parsePublicApiBaseUrl(
        value,
        (helpers.state.ancestors as { NODE_ENV?: string }[])[0]?.NODE_ENV,
      ),
    )
    .required(),
  // Спека 1.5, раздел 1.1: «production по умолчанию использует
  // S3-совместимое хранилище, локальная реализация допустима только для
  // одного экземпляра приложения в разработке». Поэтому:
  // - в production значение по умолчанию `s3`, а `local` не проходит;
  // - в development и test по умолчанию `local` (запуск без контейнера S3).
  PHOTO_STORAGE_DRIVER: Joi.when('NODE_ENV', {
    is: 'production',
    then: Joi.string().valid('s3').default('s3').messages({
      'any.only': 'local photo storage is for development only',
    }),
    otherwise: Joi.string().valid('local', 's3').default('local'),
  }),
  PHOTO_STORAGE_DIR: Joi.string().optional().default('storage/photos'),
  // S3-совместимое хранилище (1.5). Локально — RustFS из docker-compose.
  // Эндпоинт пустой → AWS S3 по региону. Для RustFS/MinIO нужен явный адрес.
  S3_ENDPOINT: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .empty('')
    .optional(),
  S3_REGION: Joi.string().optional().default('us-east-1'),
  // Имя бакета по правилам S3: 3–63 символа, строчные буквы, цифры, `.`, `-`.
  S3_BUCKET: whenS3(Joi.string().pattern(/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/)),
  // Адресация `http://host/bucket/key` вместо `http://bucket.host/key`:
  // RustFS и MinIO на localhost не умеют поддомены бакетов.
  S3_FORCE_PATH_STYLE: Joi.boolean().optional().default(true),
  // Ключи доступа — секреты: обязательны при `s3`, без значения по
  // умолчанию, заглушки из `.env.example` отвергаются. Длины: идентификатор
  // ключа AWS — 20 символов, секрет — 40; меньше 16 и 32 не бывает у
  // настоящих ключей и почти наверняка означает опечатку.
  S3_ACCESS_KEY_ID: whenS3(
    Joi.string()
      .min(16)
      .invalid(...ALL_PLACEHOLDERS),
  ),
  S3_SECRET_ACCESS_KEY: whenS3(
    Joi.string()
      .min(32, 'utf8')
      .invalid(...ALL_PLACEHOLDERS, Joi.ref('S3_ACCESS_KEY_ID')),
  ),
  // Спека 1.4, раздел 1.6: «собственный профиль и фотография — не более
  // 120 запросов пользователя за минуту, чужие — не более 60».
  PROFILE_SELF_RATE_LIMIT: Joi.number()
    .integer()
    .min(1)
    .optional()
    .default(120),
  PROFILE_FOREIGN_RATE_LIMIT: Joi.number()
    .integer()
    .min(1)
    .optional()
    .default(60),
  PROFILE_RATE_TTL: Joi.number().integer().min(1).optional().default(60000),

  /**
   * Изменение профиля (задание 1.5)
   */
  // Спека 1.5, раздел 1.6: «PATCH и операции фотографии допускают не более
  // 30 изменяющих запросов пользователя за час». В env — только ради тестов.
  PROFILE_UPDATE_RATE_LIMIT: Joi.number()
    .integer()
    .min(1)
    .optional()
    .default(30),
  PROFILE_UPDATE_RATE_TTL: Joi.number()
    .integer()
    .min(1)
    .optional()
    .default(3_600_000),
  // «EMAIL_CHANGE_METHOD имеет одно серверное значение otp или magic_link».
  EMAIL_CHANGE_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .optional()
    .default('otp'),
  // Страница фронтенда для magic link: токен дописывается во фрагмент `#token=`.
  EMAIL_CHANGE_CONFIRM_URL: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .optional()
    .default('http://localhost:5174/profile/email/confirm'),

  /**
   * Registration (задание 1.0)
   */
  // Флаг сценария «регистрация». По умолчанию выключен: аккаунт активен сразу.
  REGISTRATION_CONFIRMATION_ENABLED: Joi.boolean().optional().default(false),
  // Способ подтверждения выбирает сервер, а не клиент (спека 1.0, «Модель»).
  REGISTRATION_CONFIRMATION_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .optional()
    .default('otp'),
  REGISTRATION_CONFIRM_URL: Joi.string()
    .uri({ scheme: ['http', 'https'] })
    .optional()
    .default('http://localhost:5174/register/confirm'),
  // «Числовой порог регистрации задаётся в конфигурации» (спека 1.0, раздел 1.6).
  REGISTRATION_RATE_LIMIT: Joi.number().integer().min(1).optional().default(5),
  REGISTRATION_RATE_TTL: Joi.number()
    .integer()
    .min(1)
    .optional()
    .default(60000),
});
