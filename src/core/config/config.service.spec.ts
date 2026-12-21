import { Test } from '@nestjs/testing';

import { ConfigModule } from './config.module';
import { ConfigService } from './config.service';
import {
  CHALLENGE_HMAC_KEY_PLACEHOLDER,
  configValidationSchema,
  isExactOrigin,
  S3_PLACEHOLDERS,
  SECRET_PLACEHOLDERS,
} from './config.validation';

/** Минимальный валидный набор переменных окружения. */
const baseEnv = {
  PORT: '3007',
  NODE_ENV: 'development',
  COOKIE_SECRET: 'secret',
  POSTGRES_HOST: 'localhost',
  POSTGRES_PORT: '5432',
  POSTGRES_USER: 'u',
  POSTGRES_PASSWORD: 'p',
  POSTGRES_DB: 'db',
  SMTP_HOST: 'localhost',
  SMTP_PORT: '1025',
  SMTP_FROM: 'App <no-reply@example.test>',
  CHALLENGE_HMAC_KEY: 'k'.repeat(48),
  JWT_ACCESS_SECRET: 'a'.repeat(48),
  JWT_REFRESH_SECRET: 'r'.repeat(48),
  LOGIN_CHALLENGE_HMAC_KEY: 'l'.repeat(48),
  AUDIT_HMAC_KEY: 'u'.repeat(48),
  EMAIL_CHANGE_HMAC_KEY: 'e'.repeat(48),
  JWT_ISSUER: 'course-api',
  JWT_AUDIENCE: 'course-web',
  APP_ORIGIN: 'http://localhost:3007',
  PUBLIC_API_BASE_URL: 'http://localhost:3007',
};

describe('configValidationSchema', () => {
  const validate = (env: Record<string, string>) =>
    configValidationSchema.validate(env, {
      allowUnknown: true,
    });

  it('приводит строки из env к типам и подставляет значения по умолчанию', () => {
    const { error, value } = validate(baseEnv);

    expect(error).toBeUndefined();
    expect(value).toMatchObject({
      PORT: 3007,
      SMTP_SECURE: false,
      LOG_LEVEL: 'info',
      SWAGGER_ENABLED: true,
    });
  });

  it('SWAGGER_ENABLED по умолчанию выключен в production', () => {
    expect(
      validate({ ...baseEnv, NODE_ENV: 'production' }).value?.SWAGGER_ENABLED,
    ).toBe(false);
  });

  it('ошибка при отсутствии обязательной переменной', () => {
    const withoutSmtp: Record<string, string> = { ...baseEnv };
    delete withoutSmtp.SMTP_HOST;

    expect(validate(withoutSmtp).error?.message).toMatch(/SMTP_HOST/);
  });

  describe('CHALLENGE_HMAC_KEY', () => {
    it('обязателен: без ключа приложение не стартует', () => {
      const env: Record<string, string> = { ...baseEnv };
      delete env.CHALLENGE_HMAC_KEY;

      expect(validate(env).error?.message).toMatch(/CHALLENGE_HMAC_KEY/);
    });

    it('короче 32 символов — ошибка', () => {
      expect(
        validate({ ...baseEnv, CHALLENGE_HMAC_KEY: 'short' }).error?.message,
      ).toMatch(/at least 32/);
    });

    it('заглушка из .env.example отвергается', () => {
      expect(
        validate({
          ...baseEnv,
          CHALLENGE_HMAC_KEY: CHALLENGE_HMAC_KEY_PLACEHOLDER,
        }).error,
      ).toBeDefined();
    });
  });

  it('регистрация: по умолчанию без подтверждения, OTP, лимит 5 за 60 с', () => {
    expect(validate(baseEnv).value).toMatchObject({
      REGISTRATION_CONFIRMATION_ENABLED: false,
      REGISTRATION_CONFIRMATION_METHOD: 'otp',
      REGISTRATION_RATE_LIMIT: 5,
      REGISTRATION_RATE_TTL: 60000,
    });
  });

  it('неизвестный способ подтверждения — ошибка', () => {
    expect(
      validate({ ...baseEnv, REGISTRATION_CONFIRMATION_METHOD: 'sms' }).error,
    ).toBeDefined();
  });
});

describe('configValidationSchema: аутентификация (1.2)', () => {
  const validate = (env: Record<string, string>) =>
    configValidationSchema.validate(env, { allowUnknown: true });
  const keys = Object.keys(
    SECRET_PLACEHOLDERS,
  ) as (keyof typeof SECRET_PLACEHOLDERS)[];

  it('значения по умолчанию из спеки', () => {
    expect(validate(baseEnv).value).toMatchObject({
      LOGIN_EMAIL_CONFIRMATION_ENABLED: false,
      LOGIN_EMAIL_CONFIRMATION_METHOD: 'otp',
      TRUSTED_ORIGINS: [],
      AUTH_COOKIE_SAME_SITE: 'strict',
      LOGIN_RATE_LIMIT: 30,
      LOGIN_RATE_TTL: 60000,
      REFRESH_RATE_LIMIT: 30,
      REFRESH_RATE_TTL: 60000,
    });
  });

  it.each(keys)('%s: обязателен', (key) => {
    const env: Record<string, string> = { ...baseEnv };
    delete env[key];
    expect(validate(env).error?.message).toContain(key);
  });

  it.each(keys)('%s: не короче 32 байт', (key) => {
    expect(
      validate({ ...baseEnv, [key]: 'x'.repeat(31) }).error?.message,
    ).toMatch(/at least 32/);
  });

  it('длина считается в байтах UTF-8, а не в символах', () => {
    // 16 кириллических букв = 32 байта: ключ проходит.
    expect(
      validate({ ...baseEnv, AUDIT_HMAC_KEY: 'ж'.repeat(16) }).error,
    ).toBeUndefined();
  });

  it.each(keys)('%s: заглушка из .env.example отвергается', (key) => {
    expect(
      validate({ ...baseEnv, [key]: SECRET_PLACEHOLDERS[key] }).error,
    ).toBeDefined();
  });

  it('одинаковые ключи запрещены', () => {
    const same = 's'.repeat(40);
    expect(
      validate({
        ...baseEnv,
        JWT_ACCESS_SECRET: same,
        JWT_REFRESH_SECRET: same,
      }).error?.message,
    ).toContain('JWT_REFRESH_SECRET');
    expect(
      validate({
        ...baseEnv,
        LOGIN_CHALLENGE_HMAC_KEY: baseEnv.CHALLENGE_HMAC_KEY,
      }).error,
    ).toBeDefined();
    expect(
      validate({ ...baseEnv, AUDIT_HMAC_KEY: baseEnv.JWT_ACCESS_SECRET }).error,
    ).toBeDefined();
  });

  it('JWT_ISSUER и JWT_AUDIENCE обязательны', () => {
    const env: Record<string, string> = { ...baseEnv };
    delete env.JWT_AUDIENCE;
    expect(validate(env).error?.message).toContain('JWT_AUDIENCE');
  });

  it('TRUSTED_ORIGINS разбирается в список точных origin', () => {
    expect(
      validate({
        ...baseEnv,
        TRUSTED_ORIGINS: ' http://localhost:5174, https://app.example.com ',
      }).value?.TRUSTED_ORIGINS,
    ).toEqual(['http://localhost:5174', 'https://app.example.com']);
    expect(
      validate({ ...baseEnv, TRUSTED_ORIGINS: '' }).value?.TRUSTED_ORIGINS,
    ).toEqual([]);
    expect(
      validate({ ...baseEnv, TRUSTED_ORIGINS: 'https://app.example.com/' })
        .error,
    ).toBeDefined();
  });

  it('APP_ORIGIN — точный origin', () => {
    expect(
      validate({ ...baseEnv, APP_ORIGIN: 'http://localhost:3007/api' }).error,
    ).toBeDefined();
  });

  it('isExactOrigin', () => {
    expect(isExactOrigin('https://a.example')).toBe(true);
    expect(isExactOrigin('https://a.example:8443')).toBe(true);
    expect(isExactOrigin('https://a.example/')).toBe(false);
    expect(isExactOrigin('ftp://a.example')).toBe(false);
    expect(isExactOrigin('not a url')).toBe(false);
  });
});

describe('ConfigService', () => {
  const saved = { ...process.env };

  afterEach(() => {
    process.env = { ...saved };
  });

  it('get() отдаёт значения уже приведённых типов', async () => {
    Object.assign(process.env, baseEnv);

    const moduleRef = await Test.createTestingModule({
      imports: [ConfigModule],
    }).compile();
    const config = moduleRef.get(ConfigService);

    expect(config.get('SMTP_PORT')).toBe(1025);
    expect(config.get('SMTP_SECURE')).toBe(false);
  });
});

describe('configValidationSchema: RBAC (1.1)', () => {
  const validate = (env: Record<string, unknown>) =>
    configValidationSchema.validate(env, { allowUnknown: true });
  const id = '0c8b3a52-2a64-4ad0-9f0a-6d2c1b7e1a11';

  it('RBAC_BOOTSTRAP_ADMIN_USER_ID необязателен, пустая строка = не задан', () => {
    expect(validate(baseEnv).error).toBeUndefined();
    expect(
      validate({ ...baseEnv, RBAC_BOOTSTRAP_ADMIN_USER_ID: '' }).value
        ?.RBAC_BOOTSTRAP_ADMIN_USER_ID,
    ).toBeUndefined();
    expect(
      validate({ ...baseEnv, RBAC_BOOTSTRAP_ADMIN_USER_ID: id }).value
        ?.RBAC_BOOTSTRAP_ADMIN_USER_ID,
    ).toBe(id);
  });

  it('не UUID — ошибка при старте, а не тихий пропуск загрузки', () => {
    expect(
      validate({
        ...baseEnv,
        RBAC_BOOTSTRAP_ADMIN_USER_ID: 'admin@example.com',
      }).error?.message,
    ).toContain('RBAC_BOOTSTRAP_ADMIN_USER_ID');
  });
});

describe('configValidationSchema: профиль (1.4)', () => {
  const validate = (env: Record<string, string>) =>
    configValidationSchema.validate(env, { allowUnknown: true });
  const production = {
    ...baseEnv,
    NODE_ENV: 'production',
    PUBLIC_API_BASE_URL: 'https://api.example.test/',
  };

  it('PUBLIC_API_BASE_URL: завершающий / срезается, в production только https', () => {
    expect(
      validate({
        ...baseEnv,
        PUBLIC_API_BASE_URL: 'https://api.example.test/v1/',
      }).value?.PUBLIC_API_BASE_URL,
    ).toBe('https://api.example.test/v1');
    expect(
      validate({
        ...production,
        PUBLIC_API_BASE_URL: 'http://api.example.test',
      }).error?.message,
    ).toMatch(/PUBLIC_API_BASE_URL/);
    expect(
      validate({ ...baseEnv, PUBLIC_API_BASE_URL: 'https://a.test/?x=1' })
        .error,
    ).toBeDefined();
  });

  it('локальное хранилище фото: по умолчанию в development, запрещено в production', () => {
    expect(validate(baseEnv).value?.PHOTO_STORAGE_DRIVER).toBe('local');
    expect(
      validate({ ...production, PHOTO_STORAGE_DRIVER: 'local' }).error?.message,
    ).toMatch(/development only/);
  });
});

describe('configValidationSchema: S3-хранилище (1.5)', () => {
  const validate = (env: Record<string, string>) =>
    configValidationSchema.validate(env, { allowUnknown: true });
  const s3 = {
    ...baseEnv,
    PHOTO_STORAGE_DRIVER: 's3',
    S3_BUCKET: 'user-photos',
    S3_ACCESS_KEY_ID: 'a'.repeat(20),
    S3_SECRET_ACCESS_KEY: 's'.repeat(40),
  };

  it('в production по умолчанию s3, и тогда ключи обязательны', () => {
    const production = {
      ...baseEnv,
      NODE_ENV: 'production',
      PUBLIC_API_BASE_URL: 'https://api.example.test',
    };
    expect(validate(production).error?.message).toMatch(/S3_BUCKET/);
    // Драйвер не задан: значение по умолчанию в production — s3.
    const s3WithoutDriver = Object.fromEntries(
      Object.entries(s3).filter(([key]) => key !== 'PHOTO_STORAGE_DRIVER'),
    );
    expect(
      validate({ ...s3WithoutDriver, ...production }).value
        ?.PHOTO_STORAGE_DRIVER,
    ).toBe('s3');
  });

  it('ключи S3: заглушки и короткие значения отвергаются', () => {
    expect(validate(s3).error).toBeUndefined();
    for (const key of Object.keys(
      S3_PLACEHOLDERS,
    ) as (keyof typeof S3_PLACEHOLDERS)[]) {
      expect(
        validate({ ...s3, [key]: S3_PLACEHOLDERS[key] }).error,
      ).toBeDefined();
    }
    expect(
      validate({ ...s3, S3_SECRET_ACCESS_KEY: 'x'.repeat(31) }).error,
    ).toBeDefined();
  });

  it('при local ключи S3 не нужны', () => {
    expect(validate(baseEnv).error).toBeUndefined();
  });
});
