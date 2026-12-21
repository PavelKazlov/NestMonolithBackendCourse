import { Module, OnModuleInit } from '@nestjs/common';

import { ConfigService } from '@/core/config/config.service';
import { ReadinessRegistry } from '@/core/health/readiness.registry';
import { LocalPhotoStorage } from './local-photo-storage';
import { PhotoStorage } from './photo-storage';
import { S3PhotoStorage } from './s3-photo-storage';

/**
 * Хранилище файлов (задания 1.4–1.5).
 *
 * Остальной код просит порт `PhotoStorage` и не знает, где лежат байты.
 * Реализацию выбирает этот модуль по `PHOTO_STORAGE_DRIVER`:
 * - `local` — каталог на диске, только разработка и тесты (Joi не пускает
 *   его в production);
 * - `s3` — любое S3-совместимое хранилище (локально RustFS из
 *   docker-compose, в production — AWS S3 или аналог).
 *
 * `useFactory` создаёт ровно один адаптер: S3-клиент не появляется, если
 * выбран `local`, и наоборот.
 *
 * Readiness `photo-storage`: каталог читается или бакет отвечает на
 * `HeadBucket`. Спека требует 503, когда хранилище недоступно, а
 * балансировщику полезно узнать об этом заранее.
 */
@Module({
  providers: [
    {
      provide: PhotoStorage,
      inject: [ConfigService],
      useFactory: (config: ConfigService): PhotoStorage =>
        config.get('PHOTO_STORAGE_DRIVER') === 's3'
          ? new S3PhotoStorage(config)
          : new LocalPhotoStorage(config),
    },
  ],
  exports: [PhotoStorage],
})
export class StorageModule implements OnModuleInit {
  constructor(
    private readonly storage: PhotoStorage,
    private readonly readiness: ReadinessRegistry,
  ) {}

  async onModuleInit(): Promise<void> {
    await this.storage.init();
    this.readiness.register('photo-storage', () => this.storage.check());
  }
}
