import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Put,
  Req,
} from '@nestjs/common';

import { RequirePermission } from './operation.declaration';
import {
  GrantBodyDto,
  PermissionBodyDto,
  RoleBodyDto,
  UserRolesBodyDto,
} from './dto/rbac-admin.dto';
import { RbacAdminService } from './rbac-admin.service';

@Controller('admin/rbac')
@RequirePermission('rbac', 'manage')
export class RbacAdminController {
  constructor(private readonly admin: RbacAdminService) {}

  @Get('roles')
  listRoles() {
    return this.admin.listRoles();
  }

  @Post('roles')
  createRole(@Body() body: RoleBodyDto, @Req() req: { authUserId: string }) {
    return this.admin.createRole(req.authUserId, body);
  }

  @Put('roles/:roleId')
  replaceRole(
    @Param('roleId', new ParseUUIDPipe()) roleId: string,
    @Body() body: RoleBodyDto,
    @Req() req: { authUserId: string },
  ) {
    return this.admin.replaceRole(req.authUserId, roleId, body);
  }

  @Delete('roles/:roleId')
  @HttpCode(HttpStatus.NO_CONTENT)
  deleteRole(
    @Param('roleId', new ParseUUIDPipe()) roleId: string,
    @Req() req: { authUserId: string },
  ) {
    return this.admin.deleteRole(req.authUserId, roleId);
  }

  @Get('permissions')
  listPermissions() {
    return this.admin.listPermissions();
  }

  @Post('permissions')
  createPermission(
    @Body() body: PermissionBodyDto,
    @Req() req: { authUserId: string },
  ) {
    return this.admin.createPermission(req.authUserId, body);
  }

  @Put('permissions/:permissionId')
  replacePermission(
    @Param('permissionId', new ParseUUIDPipe()) permissionId: string,
    @Body() body: PermissionBodyDto,
    @Req() req: { authUserId: string },
  ) {
    return this.admin.replacePermission(req.authUserId, permissionId, body);
  }

  @Delete('permissions/:permissionId')
  @HttpCode(HttpStatus.NO_CONTENT)
  deletePermission(
    @Param('permissionId', new ParseUUIDPipe()) permissionId: string,
    @Req() req: { authUserId: string },
  ) {
    return this.admin.deletePermission(req.authUserId, permissionId);
  }

  @Get('grants')
  listGrants() {
    return this.admin.listGrants();
  }

  @Post('grants')
  createGrant(@Body() body: GrantBodyDto, @Req() req: { authUserId: string }) {
    return this.admin.createGrant(req.authUserId, body);
  }

  @Put('grants/:grantId')
  replaceGrant(
    @Param('grantId', new ParseUUIDPipe()) grantId: string,
    @Body() body: GrantBodyDto,
    @Req() req: { authUserId: string },
  ) {
    return this.admin.replaceGrant(req.authUserId, grantId, body);
  }

  @Delete('grants/:grantId')
  @HttpCode(HttpStatus.NO_CONTENT)
  deleteGrant(
    @Param('grantId', new ParseUUIDPipe()) grantId: string,
    @Req() req: { authUserId: string },
  ) {
    return this.admin.deleteGrant(req.authUserId, grantId);
  }

  @Get('users/:userId/roles')
  listUserRoles(@Param('userId', new ParseUUIDPipe()) userId: string) {
    return this.admin.listUserRoles(userId);
  }

  @Put('users/:userId/roles')
  replaceUserRoles(
    @Param('userId', new ParseUUIDPipe()) userId: string,
    @Body() body: UserRolesBodyDto,
    @Req() req: { authUserId: string },
  ) {
    return this.admin.replaceUserRoles(req.authUserId, userId, body.roleIds);
  }
}
