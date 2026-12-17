import {
  ExecutionContext,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';

import { UserStatus } from '../users/entities/user.entity';
import { UsersService } from '../users/users.service';
import { AccessAuthGuard } from './access-auth.guard';
import { AuthAuditService } from './auth-audit.service';
import { AuthTokenService } from './auth-token.service';

function context(cookies: Record<string, string | undefined>) {
  const req: { cookies: typeof cookies; id: string; authUserId?: string } = {
    cookies,
    id: 'req-1',
  };
  return {
    req,
    ctx: {
      switchToHttp: () => ({ getRequest: () => req }),
    } as ExecutionContext,
  };
}

describe('AccessAuthGuard', () => {
  const tokens = {
    verify: jest.fn(),
  };
  const users = {
    findAuthState: jest.fn(),
  };
  const audit = { log: jest.fn() };
  const guard = new AccessAuthGuard(
    tokens as unknown as AuthTokenService,
    users as unknown as UsersService,
    audit as unknown as AuthAuditService,
  );

  beforeEach(() => {
    jest.resetAllMocks();
  });

  it('rejects a missing cookie as an invalid session', async () => {
    const { ctx } = context({});
    await expect(guard.canActivate(ctx)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(audit.log).toHaveBeenCalledWith(
      expect.objectContaining({ category: 'missing' }),
    );
  });

  it('stores only the user id for an active user', async () => {
    tokens.verify.mockReturnValue({ userId: 'user-1' });
    users.findAuthState.mockResolvedValue({
      id: 'user-1',
      status: UserStatus.ACTIVE,
    });
    const { ctx, req } = context({ access_token: 'token' });

    await expect(guard.canActivate(ctx)).resolves.toBe(true);
    expect(req.authUserId).toBe('user-1');
  });

  it('rejects an inactive user without describing the status', async () => {
    tokens.verify.mockReturnValue({ userId: 'user-1' });
    users.findAuthState.mockResolvedValue({
      id: 'user-1',
      status: UserStatus.BLOCKED,
    });
    const { ctx } = context({ access_token: 'token' });

    try {
      await guard.canActivate(ctx);
      throw new Error('expected rejection');
    } catch (error) {
      expect(error).toBeInstanceOf(UnauthorizedException);
      expect((error as UnauthorizedException).getResponse()).toEqual({
        statusCode: 401,
        code: 'invalid_session',
        message: 'Invalid session',
      });
    }
    expect(audit.log).toHaveBeenCalledWith(
      expect.objectContaining({ category: 'user_inactive', userId: 'user-1' }),
    );
  });

  it('returns 503 when the database is unavailable', async () => {
    tokens.verify.mockReturnValue({ userId: 'user-1' });
    users.findAuthState.mockRejectedValue(
      Object.assign(new Error('connect'), { code: 'ECONNREFUSED' }),
    );
    const { ctx } = context({ access_token: 'token' });

    await expect(guard.canActivate(ctx)).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );
  });
});
