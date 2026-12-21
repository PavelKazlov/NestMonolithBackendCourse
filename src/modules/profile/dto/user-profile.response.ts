import { ApiProperty } from '@nestjs/swagger';

import { UserStatus } from '@/modules/users/user.entity';
import type { SafeProfile } from '../safe-profile';

/**
 * Схема safe profile для OpenAPI (спека 1.4, 1.3.3).
 *
 * Класс нужен только Swagger: сам ответ строит проектор `toSafeProfile`
 * (разрешающий список). `implements SafeProfile` заставляет компилятор
 * следить, чтобы документация и код не разошлись по составу полей.
 */
export class UserProfileResponse implements SafeProfile {
  @ApiProperty({ format: 'uuid' })
  id!: string;

  @ApiProperty({
    example: 'user@example.com',
    description: 'Полный нормализованный email, без маскирования',
  })
  email!: string;

  @ApiProperty({
    type: String,
    nullable: true,
    maxLength: 80,
    example: 'Anna Ivanova',
    description: 'NFC, 1–80 кодовых точек; null — имя не задано',
  })
  displayName!: string | null;

  @ApiProperty({
    type: String,
    nullable: true,
    format: 'uri',
    example: 'https://api.example.test/users/0b6f.../photo',
    description:
      'Защищённая операция API; null — фото нет или статус deleting/deleted',
  })
  photoUrl!: string | null;

  @ApiProperty({ enum: UserStatus })
  status!: UserStatus;

  @ApiProperty({ format: 'date-time', description: 'UTC, RFC 3339' })
  createdAt!: string;

  @ApiProperty({ format: 'date-time', description: 'UTC, RFC 3339' })
  updatedAt!: string;
}
