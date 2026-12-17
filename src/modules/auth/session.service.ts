import { Injectable } from '@nestjs/common';

import { UserStatus } from '../users/entities/user.entity';
import { UsersService } from '../users/users.service';
import { AuthAuditService } from './auth-audit.service';
import {
  AuthCookieReply,
  CookieSameSite,
  clearAuthCookies,
  setAuthCookies,
} from './auth-cookies';
import { AuthTokenService } from './auth-token.service';
import { invalidSession, unavailable } from './auth.errors';
import { isPersistenceFailure } from './persistence.error';

export interface SessionContext {
  requestId: string;
  reply: AuthCookieReply;
  sameSite: CookieSameSite;
}

@Injectable()
export class SessionService {
  constructor(
    private readonly usersService: UsersService,
    private readonly tokens: AuthTokenService,
    private readonly audit: AuthAuditService,
  ) {}

  async refresh(
    refreshToken: string | undefined,
    ctx: SessionContext,
  ): Promise<void> {
    if (!refreshToken) {
      this.audit.log({
        event: 'refresh_failed',
        result: 'invalid_session',
        category: 'missing',
        requestId: ctx.requestId,
      });
      throw invalidSession();
    }

    const verified = this.tokens.verify(refreshToken, 'refresh');
    if ('error' in verified) {
      this.audit.log({
        event: 'refresh_failed',
        result: 'invalid_session',
        category: verified.error,
        requestId: ctx.requestId,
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
          requestId: ctx.requestId,
          userId: verified.userId,
        });
        throw unavailable();
      }
      throw error;
    }

    if (!user || user.status !== UserStatus.ACTIVE) {
      this.audit.log({
        event: 'refresh_failed',
        result: 'invalid_session',
        category: 'user_inactive',
        requestId: ctx.requestId,
        userId: verified.userId,
      });
      throw invalidSession();
    }

    let tokens: { accessToken: string; refreshToken: string };
    try {
      tokens = this.tokens.signPair(user.id);
    } catch {
      this.audit.log({
        event: 'dependency_unavailable',
        result: 'signature',
        category: 'signature',
        requestId: ctx.requestId,
        userId: user.id,
      });
      throw unavailable();
    }

    setAuthCookies(ctx.reply, tokens, ctx.sameSite);
    this.audit.log({
      event: 'refresh_succeeded',
      result: 'authenticated',
      requestId: ctx.requestId,
      userId: user.id,
    });
  }

  logout(ctx: SessionContext): void {
    clearAuthCookies(ctx.reply, ctx.sameSite);
    this.audit.log({
      event: 'logout',
      result: 'cleared',
      requestId: ctx.requestId,
    });
  }
}
