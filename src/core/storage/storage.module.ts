import { Module, OnModuleInit } from '@nestjs/common';

import { ReadinessRegistry } from '@/core/health/readiness.registry';
import { LocalPhotoStorage } from './local-photo-storage';
import { PhotoStorage } from './photo-storage';

/**
 * Хранилище файлов (задание 1.4).
 *
 * Остальной код просит порт `PhotoStorage` и не знает, где лежат байты.
 * Реализацию выбирает этот модуль по `PHOTO_STORAGE_DRIVER`. Пока вариант
 * один — `local`; S3-совместимый адаптер добавится в 1.5 вместе с загрузкой,
 * и меняться будет только этот файл.
 *
 * Readiness `photo-storage`: спека 1.4 требует 503, когда хранилище
 * недоступно, а балансировщику полезно узнать об этом заранее.
 */
@Module({
  providers: [
    LocalPhotoStorage,
    { provide: PhotoStorage, useExisting: LocalPhotoStorage },
  ],
  exports: [PhotoStorage],
})
export class StorageModule implements OnModuleInit {
  constructor(
    private readonly local: LocalPhotoStorage,
    private readonly readiness: ReadinessRegistry,
  ) {}

  async onModuleInit(): Promise<void> {
    await this.local.ensureRoot();
    this.readiness.register('photo-storage', () => this.local.check());
  }
}
