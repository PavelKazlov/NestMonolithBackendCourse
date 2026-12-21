import { ApiPropertyOptional } from '@nestjs/swagger';
import { Transform } from 'class-transformer';
import {
  IsEmail,
  IsIn,
  IsOptional,
  IsString,
  MaxLength,
  registerDecorator,
  ValidateIf,
  ValidationArguments,
} from 'class-validator';

import { normalizeEmail } from '@/modules/auth/registration/dto/register.dto';
import { UserStatus } from '@/modules/users/user.entity';
import { displayNameProblem, normalizeDisplayName } from './display-name';

/** Статусы, которые PATCH может установить (спека 1.5, 1.3.1). */
export const EDITABLE_STATUSES = [
  UserStatus.Active,
  UserStatus.Blocked,
] as const;
export type EditableStatus = (typeof EDITABLE_STATUSES)[number];

/** Валидатор имени после нормализации: длина в кодовых точках и C0/C1. */
function IsDisplayName() {
  return (object: object, propertyName: string) =>
    registerDecorator({
      name: 'isDisplayName',
      target: object.constructor,
      propertyName,
      validator: {
        validate: (value: unknown) =>
          typeof value === 'string' && displayNameProblem(value) === null,
        defaultMessage: (args: ValidationArguments) =>
          typeof args.value === 'string'
            ? (displayNameProblem(args.value) ?? 'displayName is invalid')
            : 'displayName must be a string or null',
      },
    });
}

/**
 * Тело `PATCH /users/{userId}` (спека 1.5, 1.3.1).
 *
 * Разрешающий список из трёх полей. Всё остальное отклоняет глобальный
 * `ValidationPipe` с `forbidNonWhitelisted`: `id`, `photoUrl`, `createdAt`,
 * `password`, `roles`, опечатка `displayname` — 400 целиком, без частичного
 * применения. Молча выбросить неизвестное поле значило бы ответить 200 на
 * запрос, который ничего не сделал из того, что клиент хотел.
 *
 * Нормализация (`@Transform`) выполняется ДО валидации: проверяем то, что
 * будет записано, а не то, что прислали.
 *
 * Кто какие поля может менять, DTO не решает — это зависит от прав и цели,
 * а их знает сервис (`email` и `status` требуют `users@update_any`).
 */
export class UpdateProfileDto {
  /**
   * `null` очищает имя — поэтому `@IsOptional()`: он пропускает и
   * отсутствующее поле, и `null`. Пустая после обрезки строка — 400
   * (для очистки только `null`).
   */
  @ApiPropertyOptional({
    type: String,
    nullable: true,
    maxLength: 80,
    example: 'Anna Ivanova',
    description:
      'Обрезка Unicode-пробелов, NFC, 1–80 кодовых точек; null очищает',
  })
  @Transform(({ value }) => normalizeDisplayName(value))
  @IsOptional()
  @IsDisplayName()
  displayName?: string | null;

  /**
   * Только с `users@update_any`. `null` недопустим: `@ValidateIf` включает
   * проверки для любого присланного значения, и `@IsString` отклонит null.
   */
  @ApiPropertyOptional({
    example: 'new@example.com',
    maxLength: 254,
    description: 'Только администратор (users@update_any); trim + lowercase',
  })
  @Transform(({ value }) => normalizeEmail(value))
  @ValidateIf((o: UpdateProfileDto) => o.email !== undefined)
  @IsString({ message: 'email must be a string' })
  @IsEmail({}, { message: 'email must be a valid email address' })
  @MaxLength(254, { message: 'email must be at most 254 characters long' })
  email?: string;

  @ApiPropertyOptional({
    enum: EDITABLE_STATUSES,
    description: 'Только администратор (users@update_any): active ↔ blocked',
  })
  @ValidateIf((o: UpdateProfileDto) => o.status !== undefined)
  @IsIn(EDITABLE_STATUSES, { message: 'status must be active or blocked' })
  status?: EditableStatus;
}

/** Имена присланных полей (для правил доступа, no-op и журнала). */
export function presentFields(dto: UpdateProfileDto): string[] {
  return (['displayName', 'email', 'status'] as const).filter(
    (field) => dto[field] !== undefined,
  );
}
