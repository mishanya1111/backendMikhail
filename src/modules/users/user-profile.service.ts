import {
  Inject,
  Injectable,
  NotFoundException,
  StreamableFile,
} from '@nestjs/common';

import { ConfigService } from '@/core/config/config.service';
import { PHOTO_STORAGE } from '@/core/photos/photo-storage';
import type { PhotoStorage } from '@/core/photos/photo-storage';
import { AuthAuditService } from '../auth/auth-audit.service';
import {
  authorizationUnavailable,
  permissionDenied,
  tooManyRequests,
  unavailable,
} from '../auth/auth.errors';
import { isPersistenceFailure } from '../auth/persistence.error';
import { RbacSnapshotService } from '../authorization/rbac-snapshot.service';
import { UserStatus } from './entities/user.entity';
import { ProfileReadLimitService } from './profile-read-limit.service';
import { SafeProfile, toSafeProfile } from './user-profile';
import { UsersService } from './users.service';

interface ReadContext {
  actorUserId: string;
  userId: string;
  requestId: string;
  operation: string;
  path: string;
}

@Injectable()
export class UserProfileService {
  constructor(
    private readonly usersService: UsersService,
    private readonly rbac: RbacSnapshotService,
    private readonly limits: ProfileReadLimitService,
    private readonly audit: AuthAuditService,
    private readonly configService: ConfigService,
    @Inject(PHOTO_STORAGE)
    private readonly photos: PhotoStorage,
  ) {}

  async getProfile(context: ReadContext): Promise<SafeProfile> {
    const started = Date.now();
    const scope = await this.admit(context, started, 'users.profile.read');
    try {
      const row = await this.usersService.findSafeProfile(context.userId);
      if (!row) {
        this.log(context, scope, 'not_found', started, 'users.profile.read');
        throw new NotFoundException();
      }
      if (scope === 'foreign') {
        this.log(context, scope, 'ok', started, 'users.profile.read');
      }
      return toSafeProfile(row, this.configService.get('PUBLIC_API_BASE_URL'));
    } catch (error) {
      this.rethrowLookup(error, context, scope, started, 'users.profile.read');
    }
  }

  async getPhoto(context: ReadContext): Promise<StreamableFile> {
    const started = Date.now();
    const scope = await this.admit(context, started, 'users.photo.read');
    try {
      const row = await this.usersService.findPhotoState(context.userId);
      if (
        !row ||
        !row.photoKey ||
        row.status === UserStatus.DELETING ||
        row.status === UserStatus.DELETED
      ) {
        this.log(context, scope, 'not_found', started, 'users.photo.read');
        throw new NotFoundException();
      }

      const stored = await this.photos.read(row.photoKey);
      if (stored.status === 'unavailable') {
        this.log(context, scope, 'unavailable', started, 'users.photo.read', {
          category: 'storage',
        });
        throw unavailable();
      }
      if (stored.status === 'not_found') {
        this.log(context, scope, 'inconsistent', started, 'users.photo.read', {
          category: 'photo_mismatch',
        });
        throw unavailable();
      }

      if (scope === 'foreign') {
        this.log(context, scope, 'ok', started, 'users.photo.read');
      }
      return new StreamableFile(stored.stream, { type: 'image/webp' });
    } catch (error) {
      this.rethrowLookup(error, context, scope, started, 'users.photo.read');
    }
  }

  private async admit(
    context: ReadContext,
    started: number,
    operation: string,
  ): Promise<'self' | 'foreign'> {
    const scope = context.userId === context.actorUserId ? 'self' : 'foreign';
    if (scope === 'foreign') {
      const decision = await this.rbac.authorize(
        context.actorUserId,
        'users',
        'read_any',
        context.requestId,
        context.operation,
      );
      if (decision === 'unavailable') {
        this.log(context, scope, 'unavailable', started, operation, {
          category: 'rbac_snapshot',
          includeTarget: false,
        });
        throw authorizationUnavailable();
      }
      if (decision === 'deny') {
        this.log(context, scope, 'permission_denied', started, operation, {
          category: 'users@read_any',
          includeTarget: false,
        });
        throw permissionDenied();
      }
    }

    const limit = this.limits.consume(context.actorUserId, scope);
    if (!limit.allowed) {
      this.log(context, scope, 'rate_limited', started, operation, {
        includeTarget: false,
      });
      throw tooManyRequests(limit.retryAfterSeconds);
    }
    return scope;
  }

  private rethrowLookup(
    error: unknown,
    context: ReadContext,
    scope: 'self' | 'foreign',
    started: number,
    operation: string,
  ): never {
    if (isPersistenceFailure(error)) {
      this.log(context, scope, 'unavailable', started, operation, {
        category: 'users',
      });
      throw unavailable();
    }
    throw error;
  }

  private log(
    context: ReadContext,
    scope: 'self' | 'foreign',
    result: string,
    started: number,
    operation: string,
    extra?: {
      category?: string;
      includeTarget?: boolean;
    },
  ): void {
    const includeTarget = extra?.includeTarget !== false;
    this.audit.log({
      event: operation,
      result,
      requestId: context.requestId,
      userId: context.actorUserId,
      actorUserId: context.actorUserId,
      targetUserId: includeTarget ? context.userId : undefined,
      scope,
      path: context.path,
      operation,
      durationMs: String(Date.now() - started),
      category: extra?.category as
        | 'storage'
        | 'photo_mismatch'
        | 'users@read_any'
        | 'rbac_snapshot'
        | 'users'
        | undefined,
    });
  }
}
