import { Injectable, Logger } from '@nestjs/common';
import { constants } from 'node:fs';
import { randomBytes } from 'node:crypto';
import {
  access,
  mkdir,
  open,
  rename,
  rm,
  unlink,
  writeFile,
} from 'node:fs/promises';
import { resolve } from 'node:path';

import { ConfigService } from '@/core/config/config.service';
import {
  PHOTO_KEY_PATTERN,
  PhotoDeleteResult,
  PhotoReadResult,
  PhotoStorage,
  PhotoWriteResult,
} from './photo-storage';

/**
 * Хранилище фотографий в локальном каталоге (`PHOTO_STORAGE_DIR`).
 *
 * Только для разработки и тестов (спека 1.4, раздел 1.1): у нескольких
 * экземпляров приложения за балансировщиком у каждого свой диск, и фото,
 * загруженное через один экземпляр, не нашлось бы на другом. Поэтому Joi
 * не пускает `PHOTO_STORAGE_DRIVER=local` в production.
 *
 * Объект — файл с именем, равным ключу: `<каталог>/<photo_key>`. Расширения
 * нет: ключ непрозрачный, а тип содержимого (`image/webp`) задаёт операция API.
 */
@Injectable()
export class LocalPhotoStorage extends PhotoStorage {
  private readonly logger = new Logger(LocalPhotoStorage.name);
  /** Абсолютный путь каталога: относительный считается от cwd процесса. */
  readonly root: string;

  constructor(config: ConfigService) {
    super();
    this.root = resolve(config.get('PHOTO_STORAGE_DIR') ?? 'storage/photos');
  }

  /** Создать каталог при старте, если его нет (удобно для `start:dev`). */
  async init(): Promise<void> {
    await mkdir(this.root, { recursive: true });
  }

  /** Readiness: каталог существует и читается. */
  async check(): Promise<void> {
    await access(this.root, constants.R_OK);
  }

  /**
   * Чтение потоком.
   *
   * Сначала `open`, потом поток. Если сразу вызвать `createReadStream(path)`,
   * ошибка «файла нет» придёт позже, событием потока, когда заголовки 200
   * уже отправлены. Открытый дескриптор отвечает на вопрос «есть ли объект»
   * ДО ответа клиенту, и мы успеваем выбрать 404/503.
   */
  async read(key: string): Promise<PhotoReadResult> {
    const path = this.pathFor(key);
    if (!path) return { kind: 'unavailable' };

    let handle: Awaited<ReturnType<typeof open>>;
    try {
      handle = await open(path, 'r');
    } catch (error: unknown) {
      if (errorCode(error) === 'ENOENT') return { kind: 'not_found' };
      this.logger.error({ err: error }, 'Photo storage read failed');
      return { kind: 'unavailable' };
    }
    try {
      const { size } = await handle.stat();
      // Поток сам закроет дескриптор, когда дочитает (autoClose по умолчанию).
      return { kind: 'found', body: handle.createReadStream(), size };
    } catch (error: unknown) {
      await handle.close().catch(() => undefined);
      this.logger.error({ err: error }, 'Photo storage stat failed');
      return { kind: 'unavailable' };
    }
  }

  /**
   * Запись через временный файл и `rename` (1.5).
   *
   * `rename` в пределах одного каталога атомарен: читатель видит либо
   * старое состояние (файла нет), либо полностью записанный файл, но не
   * половину. Если процесс упадёт посреди записи, останется только
   * временный файл с точкой в имени — по такому имени объект не прочитать
   * (ключ без точек), и он не притворится фотографией.
   */
  async write(key: string, body: Buffer): Promise<PhotoWriteResult> {
    const path = this.pathFor(key);
    if (!path) return { kind: 'unavailable' };
    const temp = `${path}.${randomBytes(6).toString('hex')}.tmp`;
    try {
      await writeFile(temp, body, { flag: 'wx' });
      await rename(temp, path);
      return { kind: 'stored' };
    } catch (error: unknown) {
      await rm(temp, { force: true }).catch(() => undefined);
      this.logger.error({ err: error }, 'Photo storage write failed');
      return { kind: 'unavailable' };
    }
  }

  async delete(key: string): Promise<PhotoDeleteResult> {
    const path = this.pathFor(key);
    if (!path) return { kind: 'unavailable' };
    try {
      await unlink(path);
      return { kind: 'found' };
    } catch (error: unknown) {
      if (errorCode(error) === 'ENOENT') return { kind: 'not_found' };
      this.logger.error({ err: error }, 'Photo storage delete failed');
      return { kind: 'unavailable' };
    }
  }

  /**
   * Путь объекта или `null` для ключа неверного формата.
   *
   * Ключ неверного формата — не «объекта нет», а нарушение данных: такой
   * ключ не пропустил бы CHECK в БД. Поэтому вызывающий получит
   * `unavailable` (503), а не 404, и сбой будет виден в журнале. Сам ключ
   * в журнал не пишем: это внутренний идентификатор объекта (спека 1.5).
   */
  private pathFor(key: string): string | null {
    if (!PHOTO_KEY_PATTERN.test(key)) {
      this.logger.error('Photo key has invalid format');
      return null;
    }
    return resolve(this.root, key);
  }
}

function errorCode(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : undefined;
}
