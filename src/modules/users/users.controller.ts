import {
  Controller,
  Delete,
  Headers,
  HttpCode,
  HttpStatus,
  NotFoundException,
  Param,
  ParseUUIDPipe,
  Req,
} from '@nestjs/common';

import { ownershipDenied } from '../auth/auth.errors';
import { DeletionReceiptService } from '../authorization/rbac-assignment.service';
import {
  Receipt,
  RequirePermission,
} from '../authorization/operation.declaration';
import { UsersService } from './users.service';

@Controller('users')
export class UsersController {
  constructor(
    private readonly usersService: UsersService,
    private readonly receipts: DeletionReceiptService,
  ) {}

  @Delete(':id')
  @RequirePermission('users', 'delete')
  @Receipt('deletion-receipt')
  @HttpCode(HttpStatus.NO_CONTENT)
  async remove(
    @Param('id', new ParseUUIDPipe()) id: string,
    @Headers('deletion-receipt') receipt: string | undefined,
    @Req() req: { authUserId?: string },
  ): Promise<void> {
    const user = await this.usersService.findById(id);
    if (!user) {
      throw new NotFoundException();
    }

    if (receipt) {
      const matches = await this.receipts.matches(id, receipt);
      if (!matches) {
        throw ownershipDenied();
      }
      await this.usersService.deleteById(id);
      return;
    }

    if (req.authUserId !== id) {
      throw ownershipDenied();
    }

    await this.usersService.deleteById(id);
  }
}
