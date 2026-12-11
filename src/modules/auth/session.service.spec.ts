import { ServiceUnavailableException } from '@nestjs/common';
import { QueryFailedError } from 'typeorm';

import { UserStatus } from '../users/entities/user.entity';
import { UsersService } from '../users/users.service';
import { AuthAuditService } from './auth-audit.service';
import { AuthTokenService } from './auth-token.service';
import { TokenSignFailedError } from './auth.errors';
import { SessionService } from './session.service';

describe('SessionService', () => {
  const users = { findAuthState: jest.fn() };
  const tokens = { verify: jest.fn(), signPair: jest.fn() };
  const audit = { log: jest.fn() };
  const service = new SessionService(
    users as unknown as UsersService,
    tokens as unknown as AuthTokenService,
    audit as unknown as AuthAuditService,
  );

  beforeEach(() => {
    jest.resetAllMocks();
  });

  it('does not set cookies when signing the new pair fails', async () => {
    tokens.verify.mockReturnValue({ userId: 'user-1' });
    users.findAuthState.mockResolvedValue({
      id: 'user-1',
      status: UserStatus.ACTIVE,
    });
    tokens.signPair.mockImplementation(() => {
      throw new TokenSignFailedError();
    });
    const reply = { setCookie: jest.fn(), clearCookie: jest.fn() };

    await expect(
      service.refresh('refresh-token', {
        requestId: 'req-1',
        reply,
        sameSite: 'strict',
      }),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    expect(reply.setCookie).not.toHaveBeenCalled();
  });

  it('returns 503 instead of 401 when the database is down', async () => {
    tokens.verify.mockReturnValue({ userId: 'user-1' });
    users.findAuthState.mockRejectedValue(
      new QueryFailedError('select', [], new Error('db')),
    );
    const reply = { setCookie: jest.fn(), clearCookie: jest.fn() };

    await expect(
      service.refresh('refresh-token', {
        requestId: 'req-1',
        reply,
        sameSite: 'strict',
      }),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    expect(reply.setCookie).not.toHaveBeenCalled();
  });
});
