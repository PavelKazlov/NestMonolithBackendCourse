import {
  Body,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  Put,
} from '@nestjs/common';
import {
  ApiCreatedResponse,
  ApiNoContentResponse,
  ApiOkResponse,
  ApiOperation,
} from '@nestjs/swagger';

import { CurrentUserId } from '@/modules/auth/session/current-user.decorator';
import {
  GrantResponse,
  PermissionResponse,
  RoleResponse,
  UserRolesResponse,
} from './dto/rbac-admin-responses.dto';
import {
  GrantBodyDto,
  PermissionBodyDto,
  RoleBodyDto,
  UserRolesBodyDto,
} from './dto/rbac-admin.dto';
import { GrantsService } from './grants.service';
import { PermissionsService } from './permissions.service';
import { IdParam, RbacAdminController } from './rbac-admin.common';
import { RolesService } from './roles.service';
import { UserRolesService } from './user-roles.service';

/**
 * Административный API RBAC (спека 1.1, разделы 1.3.2–1.3.5).
 *
 * Контроллеры тонкие: достают из запроса проверенный `actorUserId`, путь
 * и тело и передают сервису. Ни бизнес-правил, ни SQL здесь нет (глава 0.3).
 * Все четыре защищены `rbac@manage` через `@RbacAdminController`.
 */

@RbacAdminController('roles')
export class RolesController {
  constructor(private readonly roles: RolesService) {}

  @Get()
  @ApiOperation({ summary: 'Список ролей' })
  @ApiOkResponse({ type: [RoleResponse] })
  list(): Promise<RoleResponse[]> {
    return this.roles.list();
  }

  @Post()
  @ApiOperation({ summary: 'Создать роль' })
  @ApiCreatedResponse({ type: RoleResponse })
  create(
    @CurrentUserId() actorUserId: string,
    @Body() body: RoleBodyDto,
  ): Promise<RoleResponse> {
    return this.roles.create(actorUserId, body);
  }

  @Put(':id')
  @ApiOperation({ summary: 'Заменить имя и описание роли' })
  @ApiOkResponse({ type: RoleResponse })
  replace(
    @CurrentUserId() actorUserId: string,
    @IdParam() id: string,
    @Body() body: RoleBodyDto,
  ): Promise<RoleResponse> {
    return this.roles.replace(actorUserId, id, body);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Удалить роль',
    description:
      'Только без назначений разрешений и без пользователей, иначе 409',
  })
  @ApiNoContentResponse()
  delete(
    @CurrentUserId() actorUserId: string,
    @IdParam() id: string,
  ): Promise<void> {
    return this.roles.delete(actorUserId, id);
  }
}

@RbacAdminController('permissions')
export class PermissionsController {
  constructor(private readonly permissions: PermissionsService) {}

  @Get()
  @ApiOperation({ summary: 'Разрешения с допустимыми действиями' })
  @ApiOkResponse({ type: [PermissionResponse] })
  list(): Promise<PermissionResponse[]> {
    return this.permissions.list();
  }

  @Post()
  @ApiOperation({ summary: 'Создать разрешение' })
  @ApiCreatedResponse({ type: PermissionResponse })
  create(
    @CurrentUserId() actorUserId: string,
    @Body() body: PermissionBodyDto,
  ): Promise<PermissionResponse> {
    return this.permissions.create(actorUserId, body);
  }

  @Put(':id')
  @ApiOperation({
    summary: 'Заменить имя, описание и набор действий',
    description:
      'Удаление действия, выбранного в конкретном назначении, — 409 action_in_use',
  })
  @ApiOkResponse({ type: PermissionResponse })
  replace(
    @CurrentUserId() actorUserId: string,
    @IdParam() id: string,
    @Body() body: PermissionBodyDto,
  ): Promise<PermissionResponse> {
    return this.permissions.replace(actorUserId, id, body);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Удалить разрешение без назначений' })
  @ApiNoContentResponse()
  delete(
    @CurrentUserId() actorUserId: string,
    @IdParam() id: string,
  ): Promise<void> {
    return this.permissions.delete(actorUserId, id);
  }
}

@RbacAdminController('grants')
export class GrantsController {
  constructor(private readonly grants: GrantsService) {}

  @Get()
  @ApiOperation({ summary: 'Назначения ролей' })
  @ApiOkResponse({ type: [GrantResponse] })
  list(): Promise<GrantResponse[]> {
    return this.grants.list();
  }

  @Post()
  @ApiOperation({
    summary: 'Создать назначение',
    description: 'Без actions или с пустым массивом — все действия разрешения',
  })
  @ApiCreatedResponse({ type: GrantResponse })
  create(
    @CurrentUserId() actorUserId: string,
    @Body() body: GrantBodyDto,
  ): Promise<GrantResponse> {
    return this.grants.create(actorUserId, body);
  }

  @Put(':id')
  @ApiOperation({ summary: 'Заменить назначение' })
  @ApiOkResponse({ type: GrantResponse })
  replace(
    @CurrentUserId() actorUserId: string,
    @IdParam() id: string,
    @Body() body: GrantBodyDto,
  ): Promise<GrantResponse> {
    return this.grants.replace(actorUserId, id, body);
  }

  @Delete(':id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Удалить назначение' })
  @ApiNoContentResponse()
  delete(
    @CurrentUserId() actorUserId: string,
    @IdParam() id: string,
  ): Promise<void> {
    return this.grants.delete(actorUserId, id);
  }
}

@RbacAdminController('users')
export class UserRolesController {
  constructor(private readonly userRoles: UserRolesService) {}

  @Get(':id/roles')
  @ApiOperation({ summary: 'Роли пользователя' })
  @ApiOkResponse({ type: UserRolesResponse })
  get(@IdParam() id: string): Promise<UserRolesResponse> {
    return this.userRoles.get(id);
  }

  @Put(':id/roles')
  @ApiOperation({
    summary: 'Заменить список ролей пользователя',
    description: 'Пустой массив снимает все роли',
  })
  @ApiOkResponse({ type: UserRolesResponse })
  replace(
    @CurrentUserId() actorUserId: string,
    @IdParam() id: string,
    @Body() body: UserRolesBodyDto,
  ): Promise<UserRolesResponse> {
    return this.userRoles.replace(actorUserId, id, body.roleIds);
  }
}
