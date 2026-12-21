import sharp from 'sharp';

import { AppException } from '@/core/errors/app.exception';
import { normalizePhoto, sniffImageFormat } from './photo-image';

const image = (width: number, height: number) =>
  sharp({
    create: { width, height, channels: 3, background: '#3366cc' },
  });

/** Ожидаемый код ошибки из `normalizePhoto`. */
const rejectsWith = async (promise: Promise<unknown>, code: string) => {
  const error = await promise.then(
    () => null,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(AppException);
  expect((error as AppException).code).toBe(code);
};

describe('photo-image', () => {
  it('сигнатуры: JPEG, PNG, WebP; прочее — null', async () => {
    expect(sniffImageFormat(await image(8, 8).jpeg().toBuffer())).toBe('jpeg');
    expect(sniffImageFormat(await image(8, 8).png().toBuffer())).toBe('png');
    expect(sniffImageFormat(await image(8, 8).webp().toBuffer())).toBe('webp');
    expect(sniffImageFormat(Buffer.from('GIF89a'))).toBeNull();
  });

  it('JPEG 2000×1000 с EXIF → WebP в рамке 1024 без метаданных', async () => {
    const jpeg = await image(2000, 1000)
      .withExif({ IFD0: { Copyright: 'secret' } })
      .jpeg()
      .toBuffer();

    const meta = await sharp(
      await normalizePhoto(jpeg, 'image/jpeg'),
    ).metadata();

    expect(meta).toMatchObject({ format: 'webp', width: 1024, height: 512 });
    expect(meta.exif).toBeUndefined();
  });

  it('заявленный MIME ≠ сигнатуре → 415; битый файл → 400; размеры → 400', async () => {
    const png = await image(100, 100).png().toBuffer();
    await rejectsWith(
      normalizePhoto(png, 'image/jpeg'),
      'unsupported_media_type',
    );
    await rejectsWith(
      normalizePhoto(png, 'image/gif'),
      'unsupported_media_type',
    );
    await rejectsWith(
      normalizePhoto(png.subarray(0, 60), 'image/png'),
      'invalid_image',
    );
    await rejectsWith(
      normalizePhoto(await image(63, 100).png().toBuffer(), 'image/png'),
      'invalid_image',
    );
  });
});
