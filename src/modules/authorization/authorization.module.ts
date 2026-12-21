import { Module } from '@nestjs/common';
import { APP_GUARD, DiscoveryModule } from '@nestjs/core';

import { TypeOrmModule } from '@nestjs/typeorm';

import { PhotoStorageModule } from '../../core/photos/photo-storage.module';
import { AuthModule } from '../auth/auth.module';
import { User } from '../users/entities/user.entity';
import { ProfileReadLimitService } from '../users/profile-read-limit.service';
import { UserProfileService } from '../users/user-profile.service';
import { UsersController } from '../users/users.controller';
import { AuthorizationGuard } from './authorization.guard';
import { RbacAdminController } from './rbac-admin.controller';
import { RbacAdminService } from './rbac-admin.service';
import {
  DeletionReceiptService,
  RbacAssignmentService,
} from './rbac-assignment.service';
import { RbacBootstrapService } from './rbac-bootstrap.service';
import { RbacController } from './rbac.controller';
import {
  RbacGrant,
  RbacGrantAction,
  RbacPermission,
  RbacPermissionAction,
  RbacPolicyState,
  RbacRole,
  UserRole,
} from './entities/rbac.entity';
import { RbacSnapshotService } from './rbac-snapshot.service';
import { RouteDeclarationService } from './route-declaration.service';

@Module({
  imports: [
    DiscoveryModule,
    AuthModule,
    PhotoStorageModule,
    TypeOrmModule.forFeature([
      RbacPolicyState,
      RbacRole,
      RbacPermission,
      RbacPermissionAction,
      RbacGrant,
      RbacGrantAction,
      UserRole,
      User,
    ]),
  ],
  controllers: [RbacController, RbacAdminController, UsersController],
  providers: [
    RouteDeclarationService,
    RbacBootstrapService,
    RbacSnapshotService,
    RbacAssignmentService,
    RbacAdminService,
    DeletionReceiptService,
    ProfileReadLimitService,
    UserProfileService,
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
