import '@fastify/multipart';
import type { FastifyRequest } from 'fastify';

import { AppException } from '@/core/errors/app.exception';
import { fileTooLargeError, invalidMultipartError } from '../profile.errors';
import { PHOTO_MAX_UPLOAD_BYTES } from './photo-image';

/** Загруженный файл: байты (не больше 5 МиБ) и заявленный клиентом MIME. */
export interface UploadedPhoto {
  bytes: Buffer;
  declaredMime: string;
}

/** Имя единственной допустимой части формы. */
const FILE_FIELD = 'file';

const ONE_FILE_ONLY = 'Exactly one part named "file" is allowed';

/**
 * Чтение `multipart/form-data` для `PUT /users/{id}/photo` (спека 1.5, 1.3.4).
 *
 * Лимиты передаются парсеру (busboy внутри `@fastify/multipart`), а не
 * проверяются после чтения:
 * - `fileSize: 5 МиБ` — парсер ПРЕКРАЩАЕТ чтение на лимите. Проверка
 *   «после» сначала прочитала бы 5 ГБ в память и только потом отказала бы;
 * - `files: 1`, `fields: 0`, `parts: 1` — второй файл или любое текстовое
 *   поле сразу дают ошибку парсера.
 *
 * Ошибки парсера переводим в коды контракта: превышение размера — 413,
 * всё остальное (лишняя часть, оборванное или битое тело, не multipart) — 400.
 * Сам файл, его имя и заголовки части в журнал не попадают.
 *
 * Тело читается ЗДЕСЬ, то есть уже после глобального guard'а: запрос без
 * сессии или права до разбора multipart не доходит.
 */
export async function readPhotoUpload(
  request: FastifyRequest,
): Promise<UploadedPhoto> {
  if (!request.isMultipart()) {
    throw invalidMultipartError('Content-Type must be multipart/form-data');
  }
  let upload: UploadedPhoto | undefined;
  try {
    const parts = request.parts({
      limits: {
        fileSize: PHOTO_MAX_UPLOAD_BYTES,
        files: 1,
        fields: 0,
        parts: 1,
      },
    });
    for await (const part of parts) {
      if (part.type !== 'file' || part.fieldname !== FILE_FIELD || upload) {
        throw invalidMultipartError(ONE_FILE_ONLY);
      }
      // `toBuffer()` бросит FST_REQ_FILE_TOO_LARGE, если файл обрезан лимитом.
      upload = { bytes: await part.toBuffer(), declaredMime: part.mimetype };
    }
  } catch (error: unknown) {
    if (error instanceof AppException) throw error;
    const code = (error as { code?: unknown } | null)?.code;
    if (code === 'FST_REQ_FILE_TOO_LARGE') throw fileTooLargeError();
    if (
      code === 'FST_FILES_LIMIT' ||
      code === 'FST_FIELDS_LIMIT' ||
      code === 'FST_PARTS_LIMIT'
    ) {
      throw invalidMultipartError(ONE_FILE_ONLY);
    }
    throw invalidMultipartError('Malformed multipart body');
  }
  if (!upload) throw invalidMultipartError('Part "file" is required');
  return upload;
}
