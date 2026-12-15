import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Transform } from 'class-transformer';
import {
  ArrayMaxSize,
  ArrayMinSize,
  ArrayUnique,
  IsArray,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  MaxLength,
} from 'class-validator';

import {
  RBAC_DESCRIPTION_MAX_LENGTH,
  RBAC_MAX_ACTIONS,
  RBAC_MAX_USER_ROLES,
  RBAC_NAME_PATTERN,
} from '@/modules/rbac/rbac.constants';

/**
 * Нормализация имён (спека 1.1, 1.3.2): обрезать края, привести к нижнему
 * регистру. Делается в `@Transform` — ДО валидации, поэтому шаблон
 * проверяет уже нормализованное значение: `' Admin '` превратится в `admin`
 * и пройдёт, а `'Ad min'` → `ad min` не пройдёт из-за пробела.
 *
 * Не-строки возвращаются как есть, чтобы их отклонил `@IsString`, а не
 * упал сам Transform.
 */
export function normalizeName(value: unknown): unknown {
  return typeof value === 'string' ? value.trim().toLowerCase() : value;
}

/** Описание: обрезать края; пустая строка сохраняется как `null` (спека 1.3.2). */
export function normalizeDescription(value: unknown): unknown {
  if (typeof value !== 'string') return value;
  const trimmed = value.trim();
  return trimmed === '' ? null : trimmed;
}

/** Массив имён нормализуется поэлементно. Не-массив отклонит `@IsArray`. */
function normalizeNames(value: unknown): unknown {
  return Array.isArray(value) ? value.map(normalizeName) : value;
}

/**
 * UUID в нижний регистр: PostgreSQL считает `ABC…` и `abc…` одним uuid,
 * а `@ArrayUnique` сравнивает строки. Без приведения повтор в разном
 * регистре прошёл бы валидацию и упал на первичном ключе (500 вместо 400).
 */
function normalizeIds(value: unknown): unknown {
  return Array.isArray(value)
    ? (value as unknown[]).map((id) =>
        typeof id === 'string' ? id.toLowerCase() : id,
      )
    : value;
}

const NAME_RULE =
  'name must be 1-64 chars: a lowercase latin letter, then a-z, 0-9, ".", "_" or "-"';
const ACTION_RULE =
  'each action must be 1-64 chars: a lowercase latin letter, then a-z, 0-9, ".", "_" or "-"';

/**
 * Общие поля роли и разрешения. Повтор одного значения в массиве — 400
 * (`@ArrayUnique` после нормализации: `['read', ' READ']` — повтор).
 */
class NamedEntityDto {
  @ApiProperty({ example: 'support', pattern: RBAC_NAME_PATTERN.source })
  @Transform(({ value }) => normalizeName(value))
  @IsString({ message: NAME_RULE })
  @Matches(RBAC_NAME_PATTERN, { message: NAME_RULE })
  name!: string;

  @ApiPropertyOptional({
    example: 'Служба поддержки',
    maxLength: RBAC_DESCRIPTION_MAX_LENGTH,
    nullable: true,
  })
  @Transform(({ value }) => normalizeDescription(value))
  @IsOptional()
  @IsString()
  @MaxLength(RBAC_DESCRIPTION_MAX_LENGTH)
  description?: string | null;
}

/** Тело `POST` и `PUT /admin/rbac/roles`. */
export class RoleBodyDto extends NamedEntityDto {}

/** Тело `POST` и `PUT /admin/rbac/permissions`. */
export class PermissionBodyDto extends NamedEntityDto {
  @ApiProperty({
    example: ['read', 'update'],
    minItems: 1,
    maxItems: RBAC_MAX_ACTIONS,
    uniqueItems: true,
  })
  @Transform(({ value }) => normalizeNames(value))
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(RBAC_MAX_ACTIONS)
  @IsString({ each: true, message: ACTION_RULE })
  @Matches(RBAC_NAME_PATTERN, { each: true, message: ACTION_RULE })
  @ArrayUnique({ message: 'actions must not contain duplicates' })
  actions!: string[];
}

/**
 * Тело `POST` и `PUT /admin/rbac/grants`.
 *
 * `actions` отсутствует или пуст — назначение ВСЕХ текущих и будущих
 * действий разрешения (`allActions: true`). Непустой — только перечисленные.
 */
export class GrantBodyDto {
  @ApiProperty({ format: 'uuid' })
  @IsUUID()
  roleId!: string;

  @ApiProperty({ format: 'uuid' })
  @IsUUID()
  permissionId!: string;

  @ApiPropertyOptional({
    example: ['read'],
    maxItems: RBAC_MAX_ACTIONS,
    uniqueItems: true,
    description: 'Пусто или нет поля — все действия разрешения',
  })
  @Transform(({ value }) => normalizeNames(value))
  @IsOptional()
  @IsArray()
  @ArrayMaxSize(RBAC_MAX_ACTIONS)
  @IsString({ each: true, message: ACTION_RULE })
  @Matches(RBAC_NAME_PATTERN, { each: true, message: ACTION_RULE })
  @ArrayUnique({ message: 'actions must not contain duplicates' })
  actions?: string[];
}

/** Тело `PUT /admin/rbac/users/{userId}/roles`. Пустой массив снимает все роли. */
export class UserRolesBodyDto {
  @ApiProperty({
    type: [String],
    format: 'uuid',
    maxItems: RBAC_MAX_USER_ROLES,
    uniqueItems: true,
  })
  @Transform(({ value }) => normalizeIds(value))
  @IsArray()
  @ArrayMaxSize(RBAC_MAX_USER_ROLES)
  @IsUUID(undefined, { each: true })
  @ArrayUnique({ message: 'roleIds must not contain duplicates' })
  roleIds!: string[];
}
