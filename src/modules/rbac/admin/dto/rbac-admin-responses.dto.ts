import { ApiProperty } from '@nestjs/swagger';

/**
 * Представления сущностей RBAC в ответах API. Только поля самой сущности:
 * никаких данных пользователей, токенов и т. п. (спека 1.3.2–1.3.5).
 * Классы нужны для OpenAPI; в коде сервисы возвращают объекты той же формы.
 */
export class RoleResponse {
  @ApiProperty({ format: 'uuid' }) id!: string;
  @ApiProperty({ example: 'support' }) name!: string;
  @ApiProperty({ type: String, nullable: true }) description!: string | null;
  @ApiProperty() createdAt!: Date;
  @ApiProperty() updatedAt!: Date;
}

export class PermissionResponse {
  @ApiProperty({ format: 'uuid' }) id!: string;
  @ApiProperty({ example: 'users' }) name!: string;
  @ApiProperty({ type: String, nullable: true }) description!: string | null;
  @ApiProperty({ example: ['delete', 'read', 'update'] }) actions!: string[];
  @ApiProperty() createdAt!: Date;
  @ApiProperty() updatedAt!: Date;
}

export class GrantResponse {
  @ApiProperty({ format: 'uuid' }) id!: string;
  @ApiProperty({ format: 'uuid' }) roleId!: string;
  @ApiProperty({ format: 'uuid' }) permissionId!: string;
  @ApiProperty({ description: 'true — все текущие и будущие действия' })
  allActions!: boolean;
  @ApiProperty({
    example: ['read'],
    description: 'Пустой при allActions = true',
  })
  actions!: string[];
  @ApiProperty() createdAt!: Date;
  @ApiProperty() updatedAt!: Date;
}

export class UserRolesResponse {
  @ApiProperty({ format: 'uuid' }) userId!: string;
  @ApiProperty({ type: [String], format: 'uuid' }) roleIds!: string[];
}
