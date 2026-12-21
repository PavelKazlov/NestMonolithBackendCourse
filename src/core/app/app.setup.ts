import compression from '@fastify/compress';
import fastifyCookie from '@fastify/cookie';
import helmet from '@fastify/helmet';
import multipart from '@fastify/multipart';
import { ValidationPipe } from '@nestjs/common';
import type { NestApplicationOptions } from '@nestjs/common';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { Logger } from 'nestjs-pino';

import { ConfigService } from '@/core/config/config.service';
import { AllExceptionsFilter } from '@/core/errors/all-exceptions.filter';
import { REQUEST_ID_HEADER, resolveRequestId } from '@/core/logger/request-id';
import { registerStrictJsonParser } from './strict-json.parser';

/**
 * HTTP-адаптер Fastify с нашей генерацией requestId.
 * Вынесен в функцию, потому что его создают и `main.ts`, и e2e-тесты.
 */
export function createFastifyAdapter(): FastifyAdapter {
  return new FastifyAdapter({
    genReqId: resolveRequestId,
    // Логи пишет pino через nestjs-pino. Встроенный логгер Fastify выключен,
    // иначе каждый запрос попадал бы в лог дважды.
    logger: false,
    // Максимальная длина параметра пути (по умолчанию в Fastify — 100).
    // Длиннее — роутер считает, что маршрут не найден, и отвечает 404 ещё до
    // guard'ов и pipes. Спека 1.4 разрешает `userId` до 128 символов и требует
    // 400 для неверного формата, поэтому порог с запасом: до 1024 символов
    // id дойдёт до `ParseUserIdPipe` и получит честный 400. Совсем длинный
    // мусор (больше 1024) по-прежнему отсекается роутером как 404.
    maxParamLength: 1024,
  });
}

/**
 * Опции создания приложения — общие для `main.ts` и e2e-тестов.
 *
 * - `bufferLogs` — логи старта копятся, пока не подключён pino, и выходят
 *   в едином JSON-формате;
 * - `bodyParser: false` (1.5) — Nest не регистрирует свой парсер JSON.
 *   Вместо него `configureApp` ставит строгий (повторяющийся ключ → 400).
 *   Два парсера одного типа Fastify не допускает. Заодно API перестаёт
 *   принимать `application/x-www-form-urlencoded`: контракт курса — JSON
 *   и multipart, форма-urlencoded получит 415.
 */
export const APP_OPTIONS: NestApplicationOptions = {
  bufferLogs: true,
  bodyParser: false,
};

/**
 * Вся «обвязка» приложения в одном месте. Вызывается из `main.ts` и из
 * e2e-тестов, поэтому тесты проверяют ровно ту конфигурацию, что работает в проде.
 *
 * Порядок важен и соответствует главе 0.5 «Middleware»:
 * requestId → логирование → CORS / security-заголовки → (позже) аутентификация →
 * авторизация → валидация → обработчик. Ошибки на любом шаге ловит фильтр.
 */
export async function configureApp(app: NestFastifyApplication): Promise<void> {
  const config = app.get(ConfigService);
  const swaggerEnabled = config.get('SWAGGER_ENABLED') === true;

  // Логгер Nest → pino. После этого `new Logger()` в любом классе пишет JSON-логи.
  app.useLogger(app.get(Logger));

  // Каждому ответу, включая 404 и ошибки, ставим X-Request-Id.
  // Хук `onRequest` Fastify срабатывает раньше маршрутизации, поэтому заголовок
  // получат даже несуществующие маршруты.
  app
    .getHttpAdapter()
    .getInstance()
    .addHook('onRequest', (request, reply, done) => {
      void reply.header(REQUEST_ID_HEADER, request.id);
      done();
    });

  // Security-заголовки (helmet): X-Content-Type-Options: nosniff,
  // X-Frame-Options, Strict-Transport-Security и т.д. Защищают в основном
  // браузерных клиентов от MIME-sniffing, clickjacking и downgrade на HTTP.
  // CSP выключаем, только когда включён Swagger UI: его страница грузит
  // inline-скрипты, а строгая CSP их заблокирует. JSON-ответам API CSP не нужна.
  await app.register(helmet, {
    contentSecurityPolicy: swaggerEnabled ? false : undefined,
  });

  await app.register(compression);

  // CORS: какие чужие origin (фронтенды) браузер пустит к нашему API.
  // Список берётся из конфигурации `TRUSTED_ORIGINS` (спека 1.2: «CORS
  // перечисляет точный origin, разрешает credentials и заголовок
  // X-CSRF-Protection»). Тот же список использует CsrfPolicy.
  // Wildcard `*` с credentials запрещён и браузером, и спекой 1.2.
  app.enableCors({
    origin: config.get('TRUSTED_ORIGINS'),
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
    // credentials: true → `Access-Control-Allow-Credentials: true`. Без него
    // браузер не отдаст странице ответ на запрос с `credentials: "include"`
    // и не сохранит cookies из Set-Cookie.
    credentials: true,
    allowedHeaders: ['Content-Type', 'X-CSRF-Protection', 'X-Request-Id'],
    preflightContinue: false,
    optionsSuccessStatus: 204,
  });

  await app.register(fastifyCookie, {
    secret: config.get('COOKIE_SECRET'),
  });

  // 1.5: строгий JSON — повторяющийся ключ даёт 400, а не «побеждает
  // последний» (см. strict-json.parser.ts).
  registerStrictJsonParser(app.getHttpAdapter().getInstance());

  // 1.5: multipart/form-data для загрузки фото. Плагин НЕ читает тело сам:
  // обработчик вызывает `request.parts()` уже после guard'ов, со своими
  // лимитами. Здесь — общие защитные лимиты на случай, если кто-то вызовет
  // разбор без своих: одна часть, без полей, файл не больше 5 МиБ.
  await app.register(multipart, {
    limits: { fileSize: 5 * 1024 * 1024, files: 1, fields: 0, parts: 1 },
  });

  // Глобальная валидация входных DTO (class-validator):
  // - whitelist: поля без декораторов валидации выбрасываются из объекта;
  // - forbidNonWhitelisted: если клиент прислал лишнее поле, ответ 400, а не
  //   молчаливое игнорирование. Спека требует отклонять неизвестные поля
  //   (1.5 PATCH, 1.7 query, 2.x multipart), а молчаливое удаление скрывает
  //   ошибки клиента вроде опечатки `displayname` вместо `displayName`;
  // - transform: строки из query и path превращаются в типы DTO (number, boolean).
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
    }),
  );

  app.useGlobalFilters(new AllExceptionsFilter());

  if (swaggerEnabled) {
    setupSwagger(app);
  }
}

/**
 * OpenAPI-документация: UI на /docs, JSON-схема на /docs-json.
 * Схема собирается из декораторов контроллеров и DTO (@ApiProperty, @ApiResponse...).
 * Авторизация описана как cookie `access_token`: так её передаёт клиент (глава 1.2).
 */
function setupSwagger(app: NestFastifyApplication): void {
  const document = SwaggerModule.createDocument(
    app,
    new DocumentBuilder()
      .setTitle('Backend Course API')
      .setDescription(
        'Монолитное HTTP API: пользователи, RBAC, трансформации файлов',
      )
      .setVersion('1.0')
      .addCookieAuth('access_token')
      .build(),
  );
  SwaggerModule.setup('docs', app, document);
}
