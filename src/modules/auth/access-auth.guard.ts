import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { FastifyRequest } from 'fastify';

import { UserStatus } from '../users/entities/user.entity';
import { UsersService } from '../users/users.service';
import { AuthAuditService } from './auth-audit.service';
import { readCookie } from './auth-cookies';
import { ACCESS_COOKIE } from './auth.constants';
import { AuthTokenService } from './auth-token.service';
import { invalidSession, unavailable } from './auth.errors';
import { isPersistenceFailure } from './persistence.error';

export type AuthenticatedRequest = FastifyRequest & { authUserId: string };

@Injectable()
export class AccessAuthGuard implements CanActivate {
  constructor(
    private readonly tokens: AuthTokenService,
    private readonly usersService: UsersService,
    private readonly audit: AuthAuditService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const requestId = String(req.id);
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
          event: 'dependency_unavailable',
          result: 'database',
          category: 'database',
          requestId,
          userId: verified.userId,
        });
        throw unavailable();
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

    req.authUserId = user.id;
    return true;
  }
}
