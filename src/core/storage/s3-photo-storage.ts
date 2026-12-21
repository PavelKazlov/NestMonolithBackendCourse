import {
  CreateBucketCommand,
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  PutObjectCommand,
  S3Client,
  S3ServiceException,
} from '@aws-sdk/client-s3';
import { Injectable, Logger } from '@nestjs/common';
import { Readable } from 'node:stream';

import { ConfigService } from '@/core/config/config.service';
import {
  PHOTO_CONTENT_TYPE,
  PHOTO_KEY_PATTERN,
  PhotoDeleteResult,
  PhotoReadResult,
  PhotoStorage,
  PhotoWriteResult,
} from './photo-storage';

/** Префикс ключей объектов в бакете: бакет может хранить не только фото. */
const KEY_PREFIX = 'photos/';

/**
 * Хранилище фотографий в S3-совместимом сервисе (задание 1.5).
 *
 * Один и тот же код работает с AWS S3, RustFS (локально, docker-compose),
 * MinIO, Ceph и т.п.: все они говорят на S3 API. Отличаются настройки:
 * - `S3_ENDPOINT` — адрес сервиса; пусто → AWS S3 по региону;
 * - `S3_FORCE_PATH_STYLE` — `http://host/bucket/key` вместо
 *   `http://bucket.host/key` (локальные сервисы не умеют поддомены).
 *
 * Что принципиально:
 * - объект лежит под `photos/<photo_key>`; ключ непрозрачный и проверяется
 *   тем же шаблоном, что CHECK в БД, — защита в глубину;
 * - клиент никогда не получает URL бакета или подписанную ссылку: байты
 *   отдаёт операция API, которая повторяет проверки доступа (спека 1.4);
 * - ошибки SDK не уходят наружу и не пишутся в журнал целиком: в них бывает
 *   URL запроса с бакетом и ключом. В лог — только имя ошибки и HTTP-статус
 *   (спека 1.5, раздел 1.5: «без URL, ключей доступа и тела ответа»).
 */
@Injectable()
export class S3PhotoStorage extends PhotoStorage {
  private readonly logger = new Logger(S3PhotoStorage.name);
  private readonly client: S3Client;
  private readonly bucket: string;
  private readonly createBucket: boolean;

  constructor(config: ConfigService) {
    super();
    this.bucket = config.get('S3_BUCKET')!;
    // Создавать бакет сами разрешаем только вне production: там бакет —
    // часть инфраструктуры (права, шифрование, жизненный цикл), и у ключа
    // приложения права `CreateBucket` быть не должно.
    this.createBucket = config.get('NODE_ENV') !== 'production';
    this.client = new S3Client({
      endpoint: config.get('S3_ENDPOINT'),
      region: config.get('S3_REGION'),
      forcePathStyle: config.get('S3_FORCE_PATH_STYLE'),
      credentials: {
        accessKeyId: config.get('S3_ACCESS_KEY_ID')!,
        secretAccessKey: config.get('S3_SECRET_ACCESS_KEY')!,
      },
      // Сбой хранилища должен стать быстрым 503, а не повиснуть запросом
      // пользователя на минуты. Одна повторная попытка SDK — на случай
      // кратковременной сетевой ошибки.
      maxAttempts: 2,
      requestHandler: { connectionTimeout: 3_000, requestTimeout: 10_000 },
    });
  }

  /**
   * Старт: убедиться, что бакет есть; вне production — создать его.
   * Ошибка не роняет процесс: readiness `photo-storage` покажет `down`,
   * а операции с фото ответят 503, пока хранилище не поднимется.
   */
  async init(): Promise<void> {
    try {
      await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
    } catch (error: unknown) {
      if (!(this.createBucket && httpStatus(error) === 404)) {
        this.logFailure('init', error);
        return;
      }
      try {
        await this.client.send(
          new CreateBucketCommand({ Bucket: this.bucket }),
        );
        this.logger.log('Photo bucket created');
      } catch (createError: unknown) {
        this.logFailure('create_bucket', createError);
      }
    }
  }

  async check(): Promise<void> {
    await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
  }

  async read(key: string): Promise<PhotoReadResult> {
    if (!PHOTO_KEY_PATTERN.test(key)) return this.invalidKey();
    try {
      const result = await this.client.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: KEY_PREFIX + key }),
      );
      // В Node.js тело ответа — поток `Readable`; читаем его потоком, не
      // загружая объект в память.
      if (!(result.Body instanceof Readable)) {
        this.logger.error('Photo storage returned a non-stream body');
        return { kind: 'unavailable' };
      }
      return {
        kind: 'found',
        body: result.Body,
        size: result.ContentLength ?? 0,
      };
    } catch (error: unknown) {
      if (httpStatus(error) === 404) return { kind: 'not_found' };
      this.logFailure('read', error);
      return { kind: 'unavailable' };
    }
  }

  async write(key: string, body: Buffer): Promise<PhotoWriteResult> {
    if (!PHOTO_KEY_PATTERN.test(key)) return this.invalidKey();
    try {
      await this.client.send(
        new PutObjectCommand({
          Bucket: this.bucket,
          Key: KEY_PREFIX + key,
          Body: body,
          ContentType: PHOTO_CONTENT_TYPE,
          ContentLength: body.length,
        }),
      );
      return { kind: 'stored' };
    } catch (error: unknown) {
      this.logFailure('write', error);
      return { kind: 'unavailable' };
    }
  }

  /**
   * S3 `DeleteObject` идемпотентен: для отсутствующего объекта он тоже
   * отвечает успехом (204) и не сообщает, был ли объект. Поэтому здесь
   * `found` значит «после вызова объекта точно нет» — для очистки этого
   * достаточно (`not_found` по спеке тоже успех).
   */
  async delete(key: string): Promise<PhotoDeleteResult> {
    if (!PHOTO_KEY_PATTERN.test(key)) return this.invalidKey();
    try {
      await this.client.send(
        new DeleteObjectCommand({ Bucket: this.bucket, Key: KEY_PREFIX + key }),
      );
      return { kind: 'found' };
    } catch (error: unknown) {
      if (httpStatus(error) === 404) return { kind: 'not_found' };
      this.logFailure('delete', error);
      return { kind: 'unavailable' };
    }
  }

  /** Ключ неверного формата — нарушение данных, а не «объекта нет» (как в local). */
  private invalidKey(): { kind: 'unavailable' } {
    this.logger.error('Photo key has invalid format');
    return { kind: 'unavailable' };
  }

  /** Только категория сбоя: имя ошибки SDK и HTTP-статус, без URL и тела. */
  private logFailure(operation: string, error: unknown): void {
    this.logger.error(
      {
        operation,
        errorName: error instanceof Error ? error.name : 'unknown',
        httpStatus: httpStatus(error),
      },
      'Photo storage request failed',
    );
  }
}

/** HTTP-статус ответа S3, если он был (сетевой сбой → `undefined`). */
function httpStatus(error: unknown): number | undefined {
  return error instanceof S3ServiceException
    ? error.$metadata.httpStatusCode
    : undefined;
}
