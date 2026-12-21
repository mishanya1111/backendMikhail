import {
  BadRequestException,
  CanActivate,
  ExecutionContext,
  Injectable,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { FastifyRequest } from 'fastify';

import { ConfigService } from '../../core/config/config.service';
import { AuthAuditService } from '../auth/auth-audit.service';
import { trustedOriginList } from '../auth/auth-cookies';
import { ACCESS_COOKIE } from '../auth/auth.constants';
import { readCookie } from '../auth/auth-cookies';
import { AuthTokenService } from '../auth/auth-token.service';
import {
  authorizationUnavailable,
  csrfRejected,
  invalidSession,
  permissionDenied,
} from '../auth/auth.errors';
import { isPersistenceFailure } from '../auth/persistence.error';
import { UserStatus } from '../users/entities/user.entity';
import { isUserId, profileUserIdFromPath } from '../users/user-id';
import { UsersService } from '../users/users.service';
import {
  AUTHZ_METADATA,
  declarationProblem,
  OperationDeclaration,
} from './operation.declaration';
import { RbacSnapshotService } from './rbac-snapshot.service';
import { RouteDeclarationService } from './route-declaration.service';

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

@Injectable()
export class AuthorizationGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly routes: RouteDeclarationService,
    private readonly tokens: AuthTokenService,
    private readonly usersService: UsersService,
    private readonly rbac: RbacSnapshotService,
    private readonly configService: ConfigService,
    private readonly audit: AuthAuditService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const handler = context.getHandler();
    const classRef = context.getClass();
    const declaration = this.reflector.getAllAndOverride<
      OperationDeclaration | undefined
    >(AUTHZ_METADATA, [handler, classRef]);
    const operation = `${classRef.name}.${handler.name}`;
    const req = context
      .switchToHttp()
      .getRequest<FastifyRequest & { authUserId?: string }>();
    const requestId = String(req.id);

    if (!this.routes.isValid() || declarationProblem(declaration)) {
      this.audit.log({
        event: 'authorization_unavailable',
        result: 'unavailable',
        requestId,
        operation,
        category: 'route_configuration',
      });
      throw authorizationUnavailable();
    }

    if (declaration?.public) {
      return true;
    }

    const profileUserId = profileUserIdFromPath(req.method, req.url ?? '');
    if (profileUserId !== null && !isUserId(profileUserId)) {
      throw new BadRequestException({
        statusCode: 400,
        message: 'Invalid user id',
      });
    }

    const receiptHeader = declaration?.receipt;
    const receipt = receiptHeader
      ? readHeader(req.headers[receiptHeader])
      : undefined;
    if (receipt) {
      return true;
    }

    if (!declaration?.permission || !declaration.action) {
      this.audit.log({
        event: 'authorization_unavailable',
        result: 'unavailable',
        requestId,
        operation,
        category: 'route_configuration',
      });
      throw authorizationUnavailable();
    }

    const userId = await this.authenticate(req, requestId);
    req.authUserId = userId;
    this.assertCsrf(req, requestId, operation, userId);

    const decision = await this.rbac.authorize(
      userId,
      declaration.permission,
      declaration.action,
      requestId,
      operation,
    );
    if (decision === 'unavailable') {
      throw authorizationUnavailable();
    }
    if (decision === 'deny') {
      if (profileUserId !== null) {
        this.audit.log({
          event: 'users.profile.read',
          result: 'permission_denied',
          requestId,
          userId,
          actorUserId: userId,
          path: (req.url ?? '').split('?')[0],
          operation,
          category: 'users@read',
        });
      }
      throw permissionDenied();
    }
    return true;
  }

  private async authenticate(
    req: FastifyRequest,
    requestId: string,
  ): Promise<string> {
    const token = readCookie(req.cookies, ACCESS_COOKIE);
    if (!token) {
      this.audit.log({
        event: 'access_denied',
        result: 'invalid_session',
        category: 'missing',
        requestId,
      });
      throw invalidSession();
    }

    const verified = this.tokens.verify(token, 'access');
    if ('error' in verified) {
      this.audit.log({
        event: 'access_denied',
        result: 'invalid_session',
        category: verified.error,
        requestId,
      });
      throw invalidSession();
    }

    let user: { id: string; status: UserStatus } | null;
    try {
      user = await this.usersService.findAuthState(verified.userId);
    } catch (error) {
      if (isPersistenceFailure(error)) {
        this.audit.log({
          event: 'authorization_unavailable',
          result: 'unavailable',
          category: 'users',
          requestId,
          userId: verified.userId,
        });
        throw authorizationUnavailable();
      }
      throw error;
    }

    if (!user || user.status !== UserStatus.ACTIVE) {
      this.audit.log({
        event: 'access_denied',
        result: 'invalid_session',
        category: 'user_inactive',
        requestId,
        userId: verified.userId,
      });
      throw invalidSession();
    }

    return user.id;
  }

  private assertCsrf(
    req: FastifyRequest,
    requestId: string,
    operation: string,
    userId: string,
  ): void {
    if (!MUTATING.has(req.method.toUpperCase())) {
      return;
    }

    const origin = readHeader(req.headers.origin);
    if (!origin) {
      return;
    }

    const apiOrigin = `${req.protocol}://${req.headers.host ?? ''}`;
    if (origin === apiOrigin) {
      return;
    }

    const trusted = trustedOriginList(
      this.configService.get('TRUSTED_FRONTEND_ORIGINS'),
    );
    const csrf = readHeader(req.headers['x-csrf-protection']);
    if (trusted.includes(origin) && csrf === '1') {
      return;
    }

    this.audit.log({
      event: 'csrf_rejected',
      result: 'rejected',
      category: 'csrf_rejected',
      requestId,
      operation,
      userId,
    });
    throw csrfRejected();
  }
}

function readHeader(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) {
    return value[0];
  }
  return value;
}
