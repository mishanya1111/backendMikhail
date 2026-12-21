import {
  Controller,
  Delete,
  Get,
  Header,
  Headers,
  HttpCode,
  HttpStatus,
  NotFoundException,
  Param,
  ParseUUIDPipe,
  Req,
  StreamableFile,
} from '@nestjs/common';
import type { FastifyRequest } from 'fastify';

import { ownershipDenied } from '../auth/auth.errors';
import { DeletionReceiptService } from '../authorization/rbac-assignment.service';
import {
  Receipt,
  RequirePermission,
} from '../authorization/operation.declaration';
import { UserProfileService } from './user-profile.service';
import { UsersService } from './users.service';

@Controller('users')
export class UsersController {
  constructor(
    private readonly usersService: UsersService,
    private readonly receipts: DeletionReceiptService,
    private readonly profiles: UserProfileService,
  ) {}

  @Get(':userId/photo')
  @RequirePermission('users', 'read')
  @Header('X-Content-Type-Options', 'nosniff')
  @Header('Cache-Control', 'private, max-age=300')
  getPhoto(
    @Param('userId') userId: string,
    @Req() req: FastifyRequest & { authUserId?: string },
  ): Promise<StreamableFile> {
    return this.profiles.getPhoto({
      actorUserId: req.authUserId ?? '',
      userId,
      requestId: String(req.id),
      operation: 'UsersController.getPhoto',
      path: (req.url ?? '').split('?')[0] ?? '',
    });
  }

  @Get(':userId')
  @RequirePermission('users', 'read')
  getProfile(
    @Param('userId') userId: string,
    @Req() req: FastifyRequest & { authUserId?: string },
  ) {
    return this.profiles.getProfile({
      actorUserId: req.authUserId ?? '',
      userId,
      requestId: String(req.id),
      operation: 'UsersController.getProfile',
      path: (req.url ?? '').split('?')[0] ?? '',
    });
  }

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
