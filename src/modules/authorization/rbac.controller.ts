import { Controller, Get, HttpCode, HttpStatus } from '@nestjs/common';

import { RequirePermission } from './operation.declaration';

@Controller('rbac')
export class RbacController {
  @Get('manage-check')
  @RequirePermission('rbac', 'manage')
  @HttpCode(HttpStatus.NO_CONTENT)
  manage(): void {
    return;
  }
}
