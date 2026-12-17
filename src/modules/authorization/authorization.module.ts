import { Module } from '@nestjs/common';
import { APP_GUARD, DiscoveryModule } from '@nestjs/core';

import { AuthModule } from '../auth/auth.module';
import { UsersController } from '../users/users.controller';
import { AuthorizationGuard } from './authorization.guard';
import {
  DeletionReceiptService,
  RbacAssignmentService,
} from './rbac-assignment.service';
import { RbacController } from './rbac.controller';
import { RbacSnapshotService } from './rbac-snapshot.service';
import { RouteDeclarationService } from './route-declaration.service';

@Module({
  imports: [DiscoveryModule, AuthModule],
  controllers: [RbacController, UsersController],
  providers: [
    RouteDeclarationService,
    RbacSnapshotService,
    RbacAssignmentService,
    DeletionReceiptService,
    AuthorizationGuard,
    {
      provide: APP_GUARD,
      useExisting: AuthorizationGuard,
    },
  ],
  exports: [
    RouteDeclarationService,
    RbacSnapshotService,
    RbacAssignmentService,
    DeletionReceiptService,
  ],
})
export class AuthorizationModule {}
