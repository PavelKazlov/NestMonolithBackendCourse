/**
 * Типизированное описание всех переменных окружения приложения.
 *
 * Ключи этого интерфейса — единственные имена, которые принимает
 * `ConfigService.get(...)`: опечатка в имени переменной станет ошибкой
 * компиляции, а не `undefined` в рантайме.
 *
 * Значения проверяются Joi-схемой в `config.validation.ts` при старте —
 * если чего-то не хватает, приложение не запустится («fail fast»).
 */
export interface Config {
  PORT: number;
  NODE_ENV: 'development' | 'production' | 'test';

  /**
   * Cookie secret
   */
  COOKIE_SECRET: string;

  /**
   * Logging & API docs
   */
  LOG_LEVEL?:
    | 'fatal'
    | 'error'
    | 'warn'
    | 'info'
    | 'debug'
    | 'trace'
    | 'silent';
  SWAGGER_ENABLED?: boolean;

  /**
   * Health check options
   */
  HEALTH_CHECK_ENABLED?: boolean;

  /**
   * Throttler options
   */
  THROTTLE_GLOBAL_TTL?: number;
  THROTTLE_GLOBAL_LIMIT?: number;

  /**
   * PostgreSQL database options
   */
  POSTGRES_HOST: string;
  POSTGRES_PORT: number;
  POSTGRES_USER: string;
  POSTGRES_PASSWORD: string;
  POSTGRES_DB: string;
  POSTGRES_SYNCHRONIZE?: boolean;
  POSTGRES_LOGGING?: boolean;
  POSTGRES_MIGRATIONS_RUN?: boolean;

  /**
   * Mail (SMTP) options
   */
  SMTP_HOST: string;
  SMTP_PORT: number;
  SMTP_SECURE?: boolean;
  SMTP_USER?: string;
  SMTP_PASSWORD?: string;
  SMTP_FROM: string;

  /**
   * Ключ HMAC для секретов из писем регистрации (1.0).
   * Вход (1.2) использует СВОЙ ключ `LOGIN_CHALLENGE_HMAC_KEY`: так требует
   * спека 1.2 («отдельный случайный ключ»).
   */
  CHALLENGE_HMAC_KEY: string;

  /**
   * Registration (задание 1.0)
   */
  REGISTRATION_CONFIRMATION_ENABLED?: boolean;
  REGISTRATION_CONFIRMATION_METHOD?: 'otp' | 'magic_link';
  /** Страница фронтенда, куда ведёт magic link. Токен дописывается во фрагмент `#token=`. */
  REGISTRATION_CONFIRM_URL?: string;
  /** Rate limit на register и resend: не больше LIMIT запросов с одного IP за TTL мс. */
  REGISTRATION_RATE_LIMIT?: number;
  REGISTRATION_RATE_TTL?: number;

  /**
   * Authentication (задание 1.2)
   */
  /** Ключ подписи access JWT (HS256). Не короче 32 байт. */
  JWT_ACCESS_SECRET: string;
  /** Ключ подписи refresh JWT. Обязательно отличается от access. */
  JWT_REFRESH_SECRET: string;
  /** Ключ HMAC для OTP и magic link входа. */
  LOGIN_CHALLENGE_HMAC_KEY: string;
  /** Ключ HMAC для необратимого служебного id email в журнале аудита. */
  AUDIT_HMAC_KEY: string;
  /** Claim `iss`: кто выпустил токен. */
  JWT_ISSUER: string;
  /** Claim `aud`: для кого токен предназначен. */
  JWT_AUDIENCE: string;
  LOGIN_EMAIL_CONFIRMATION_ENABLED?: boolean;
  LOGIN_EMAIL_CONFIRMATION_METHOD?: 'otp' | 'magic_link';
  /** Страница фронтенда для magic link входа. Токен дописывается во фрагмент `#token=`. */
  LOGIN_CONFIRM_URL?: string;
  /** Публичный origin самого API, например `https://api.example.com`. */
  APP_ORIGIN: string;
  /** Доверенные frontend-origin (уже разобранный список). */
  TRUSTED_ORIGINS: string[];
  AUTH_COOKIE_SAME_SITE?: 'strict' | 'none';
  LOGIN_RATE_LIMIT?: number;
  LOGIN_RATE_TTL?: number;
  REFRESH_RATE_LIMIT?: number;
  REFRESH_RATE_TTL?: number;
  /** UUID пользователя, который при начальной загрузке RBAC получит роль `admin`. */
  RBAC_BOOTSTRAP_ADMIN_USER_ID?: string;

  /**
   * Профиль пользователя (задание 1.4)
   */
  /**
   * Внешний адрес API, из которого строится `photoUrl`
   * (`{PUBLIC_API_BASE_URL}/users/{id}/photo`). Уже без завершающего `/`.
   */
  PUBLIC_API_BASE_URL: string;
  /** Реализация хранилища фотографий: `local` (только не production) или `s3`. */
  PHOTO_STORAGE_DRIVER?: 'local' | 's3';
  /** Каталог локального хранилища фотографий. */
  PHOTO_STORAGE_DIR?: string;
  /** Лимит чтений СВОЕГО профиля и фото на пользователя за окно. */
  PROFILE_SELF_RATE_LIMIT?: number;
  /** Лимит чтений ЧУЖИХ профилей и фото на пользователя за окно. */
  PROFILE_FOREIGN_RATE_LIMIT?: number;
  /** Окно лимитов профиля, мс. */
  PROFILE_RATE_TTL?: number;
  /** S3-совместимое хранилище (1.5): адрес; пусто — AWS S3 по региону. */
  S3_ENDPOINT?: string;
  S3_REGION?: string;
  /** Бакет фотографий. Обязателен при `PHOTO_STORAGE_DRIVER=s3`. */
  S3_BUCKET?: string;
  /** Адресация бакета путём, а не поддоменом (RustFS, MinIO). */
  S3_FORCE_PATH_STYLE?: boolean;
  /** Ключи доступа к S3. Обязательны при `PHOTO_STORAGE_DRIVER=s3`. */
  S3_ACCESS_KEY_ID?: string;
  S3_SECRET_ACCESS_KEY?: string;

  /**
   * Изменение профиля (задание 1.5)
   */
  /** Лимит изменяющих запросов (PATCH и фото) на пользователя за окно. */
  PROFILE_UPDATE_RATE_LIMIT?: number;
  /** Окно лимита изменений, мс (по спеке — час). */
  PROFILE_UPDATE_RATE_TTL?: number;
  /** Ключ HMAC для OTP и magic link смены email. Не короче 32 байт. */
  EMAIL_CHANGE_HMAC_KEY: string;
  /** Способ подтверждения нового email, выбранный сервером. */
  EMAIL_CHANGE_METHOD?: 'otp' | 'magic_link';
  /** Страница фронтенда для magic link смены email. */
  EMAIL_CHANGE_CONFIRM_URL?: string;
}
