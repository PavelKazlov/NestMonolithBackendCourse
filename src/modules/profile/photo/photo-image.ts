import sharp from 'sharp';

import {
  invalidImageError,
  unsupportedMediaTypeError,
} from '../profile.errors';

/** Лимиты из спеки 1.5 (раздел 1.3.4). */
export const PHOTO_MAX_UPLOAD_BYTES = 5 * 1024 * 1024;
export const PHOTO_MAX_OUTPUT_BYTES = 2 * 1024 * 1024;
export const PHOTO_MIN_SIDE = 64;
export const PHOTO_MAX_SIDE = 4096;
/** Итоговая рамка: большее изображение уменьшается до 1024×1024. */
export const PHOTO_OUTPUT_BOX = 1024;
/** Качество WebP: компромисс «размер / видимые артефакты» для аватаров. */
const WEBP_QUALITY = 82;

type ImageFormat = 'jpeg' | 'png' | 'webp';

/** Допустимые заявленные MIME-типы части `file`. */
const DECLARED_FORMATS: Record<string, ImageFormat> = {
  'image/jpeg': 'jpeg',
  'image/png': 'png',
  'image/webp': 'webp',
};

/**
 * Формат по СИГНАТУРЕ — первым байтам файла («магическим числам»):
 * - JPEG: `FF D8 FF`;
 * - PNG: `89 50 4E 47 0D 0A 1A 0A` (`\x89PNG\r\n\x1a\n`);
 * - WebP: контейнер RIFF — `RIFF` + 4 байта длины + `WEBP`.
 * GIF, AVIF, SVG, HEIC и всё прочее здесь не узнаётся → `null` → 415.
 */
export function sniffImageFormat(bytes: Buffer): ImageFormat | null {
  if (
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  ) {
    return 'jpeg';
  }
  if (
    bytes.length >= 8 &&
    bytes
      .subarray(0, 8)
      .equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
  ) {
    return 'png';
  }
  if (
    bytes.length >= 12 &&
    bytes.toString('latin1', 0, 4) === 'RIFF' &&
    bytes.toString('latin1', 8, 12) === 'WEBP'
  ) {
    return 'webp';
  }
  return null;
}

/**
 * APNG (анимированный PNG) — обычный PNG с чанком `acTL` до данных
 * изображения. libvips читает из него только первый кадр и анимацию не
 * сообщает, поэтому ищем чанк сами: спека требует отклонять анимацию.
 */
function isAnimatedPng(bytes: Buffer): boolean {
  const idat = bytes.indexOf('IDAT', 8, 'latin1');
  const actl = bytes.indexOf('acTL', 8, 'latin1');
  return actl !== -1 && (idat === -1 || actl < idat);
}

/**
 * Проверка и нормализация фотографии (спека 1.5, 1.3.4, «Правила файла»).
 *
 * Почему недостаточно расширения и `Content-Type`. И то и другое задаёт
 * клиент: файл `photo.jpg` с `image/jpeg` может оказаться SVG со скриптом
 * или HTML. Поэтому три независимых свидетельства должны совпасть:
 * заявленный MIME, сигнатура байтов и формат, который реально распознал
 * декодер. Любое расхождение — 415.
 *
 * Почему изображение ПЕРЕКОДИРУЕТСЯ, а не сохраняется как есть:
 * - полное декодирование доказывает, что это картинка, а не что-то с
 *   «правильным» заголовком (повреждённый файл → 400);
 * - новый WebP собирается из пикселей: исходный контейнер со всем, что
 *   в него можно спрятать (EXIF с GPS-координатами, ICC-комментарии,
 *   полиглот-файлы), не доходит до хранилища;
 * - размер ограничен: 1024×1024 и не больше 2 МиБ.
 *
 * Защита от «декомпрессионной бомбы» (маленький файл → гигантская
 * картинка в памяти): размеры читаются из заголовка ДО декодирования
 * пикселей, а `limitInputPixels` не даст sharp раскрыть больше 4096×4096.
 */
export async function normalizePhoto(
  bytes: Buffer,
  declaredMime: string,
): Promise<Buffer> {
  // Шаг 2 «Правил файла»: заявленный MIME и сигнатура → иначе 415.
  const declared =
    DECLARED_FORMATS[declaredMime.split(';')[0].trim().toLowerCase()];
  const sniffed = sniffImageFormat(bytes);
  if (!declared || !sniffed || declared !== sniffed) {
    throw unsupportedMediaTypeError();
  }

  const options: sharp.SharpOptions = {
    limitInputPixels: PHOTO_MAX_SIDE * PHOTO_MAX_SIDE,
    // Предупреждение декодера (обрезанный JPEG и т.п.) — уже ошибка:
    // «полное декодирование» значит, что файл цел целиком.
    failOn: 'warning',
  };

  // Заголовок: формат по мнению декодера, размеры, число кадров.
  let meta: sharp.Metadata;
  try {
    meta = await sharp(bytes, options).metadata();
  } catch {
    throw invalidImageError('Image could not be decoded');
  }
  if (meta.format !== sniffed) throw unsupportedMediaTypeError();

  // Шаг 3: один неанимированный кадр, 64×64 … 4096×4096.
  if ((meta.pages ?? 1) > 1 || (sniffed === 'png' && isAnimatedPng(bytes))) {
    throw invalidImageError('Animated images are not accepted');
  }
  const { width = 0, height = 0 } = meta;
  if (
    width < PHOTO_MIN_SIDE ||
    height < PHOTO_MIN_SIDE ||
    width > PHOTO_MAX_SIDE ||
    height > PHOTO_MAX_SIDE
  ) {
    throw invalidImageError(
      `Image must be from ${PHOTO_MIN_SIDE}x${PHOTO_MIN_SIDE} to ${PHOTO_MAX_SIDE}x${PHOTO_MAX_SIDE} pixels`,
    );
  }

  // Шаги 4–5: EXIF-поворот, рамка 1024 без увеличения, WebP без метаданных.
  // - `.rotate()` без аргумента поворачивает по тегу EXIF Orientation:
  //   после удаления EXIF «лежащая на боку» фотография иначе так и осталась бы;
  // - `fit: 'inside'` сохраняет пропорции, `withoutEnlargement` не растягивает
  //   маленькие изображения;
  // - sharp по умолчанию НЕ переносит метаданные (EXIF, ICC, XMP) в результат:
  //   `withMetadata()` мы не вызываем намеренно.
  let output: Buffer;
  try {
    output = await sharp(bytes, options)
      .rotate()
      .resize({
        width: PHOTO_OUTPUT_BOX,
        height: PHOTO_OUTPUT_BOX,
        fit: 'inside',
        withoutEnlargement: true,
      })
      .webp({ quality: WEBP_QUALITY })
      .toBuffer();
  } catch {
    throw invalidImageError('Image is corrupted');
  }
  if (output.length > PHOTO_MAX_OUTPUT_BYTES) {
    throw invalidImageError('Normalized image exceeds 2 MiB');
  }
  return output;
}
