import {
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { QueryFailedError } from 'typeorm';

import { ConfigService } from '../../core/config/config.service';
import { UserStatus } from '../users/entities/user.entity';
import { UsersService } from '../users/users.service';
import { AuthAuditService } from './auth-audit.service';
import { AuthCryptoService } from './auth-crypto.service';
import { AuthTokenService } from './auth-token.service';
import { LoginAttempt } from './entities/login-attempt.entity';
import { LoginFailureLimitService } from './login-failure-limit.service';
import { LoginService } from './login.service';
import { MailService } from '../../core/mail/mail.service';
import { Repository } from 'typeorm';

const activeUser = {
  id: 'user-1',
  email: 'user@example.com',
  passwordHash: 'hash',
  status: UserStatus.ACTIVE,
};

function build() {
  const attempts = {
    findOne: jest.fn().mockResolvedValue(null),
  };
  const users = {
    findByEmail: jest.fn().mockResolvedValue(activeUser),
    lockById: jest.fn(),
    findById: jest.fn(),
  };
  const crypto = {
    verifyPassword: jest.fn().mockResolvedValue(true),
    verifyDummyPassword: jest.fn(),
    auditSubjectRef: jest.fn().mockReturnValue('subject'),
  };
  const tokens = { signPair: jest.fn() };
  const mail = { sendLoginChallengeEmail: jest.fn() };
  const config = {
    get: (key: string) =>
      key === 'LOGIN_EMAIL_CONFIRMATION_ENABLED' ? false : 'otp',
  };
  const failure = {
    check: jest.fn().mockReturnValue({ blocked: false, retryAfterSeconds: 0 }),
    record: jest.fn(),
  };
  const audit = { log: jest.fn() };
  const service = new LoginService(
    attempts as unknown as Repository<LoginAttempt>,
    users as unknown as UsersService,
    crypto as unknown as AuthCryptoService,
    tokens as unknown as AuthTokenService,
    mail as unknown as MailService,
    config as unknown as ConfigService,
    failure as unknown as LoginFailureLimitService,
    audit as unknown as AuthAuditService,
  );
  const reply = { setCookie: jest.fn(), clearCookie: jest.fn() };
  return { service, tokens, mail, reply, config, attempts };
}

describe('LoginService failure handling', () => {
  it('does not set cookies when signing fails', async () => {
    const { service, tokens, mail, reply } = build();
    tokens.signPair.mockImplementation(() => {
      throw new Error('sign');
    });

    await expect(
      service.login(
        { email: 'user@example.com', password: 'Password1' },
        { requestId: 'req', ip: '127.0.0.1', reply, sameSite: 'strict' },
      ),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    expect(reply.setCookie).not.toHaveBeenCalled();
    expect(mail.sendLoginChallengeEmail).not.toHaveBeenCalled();
  });

  it('does not send mail when the attempt transaction fails', async () => {
    const { service, mail, reply, config, attempts } = build();
    (config as { get: (key: string) => unknown }).get = (key: string) =>
      key === 'LOGIN_EMAIL_CONFIRMATION_ENABLED' ? true : 'otp';
    attempts.findOne.mockResolvedValue(null);
    jest
      .spyOn(service, 'issueAttempt')
      .mockRejectedValue(new QueryFailedError('insert', [], new Error('db')));

    await expect(
      service.login(
        { email: 'user@example.com', password: 'Password1' },
        { requestId: 'req', ip: '127.0.0.1', reply, sameSite: 'strict' },
      ),
    ).rejects.toBeInstanceOf(ServiceUnavailableException);
    expect(mail.sendLoginChallengeEmail).not.toHaveBeenCalled();
    expect(reply.setCookie).not.toHaveBeenCalled();
  });

  it('returns the same credentials error when the password does not match', async () => {
    const { service, reply, mail } = build();
    const crypto = (
      service as unknown as { cryptoService: { verifyPassword: jest.Mock } }
    ).cryptoService;
    crypto.verifyPassword.mockResolvedValue(false);

    await expect(
      service.login(
        { email: 'user@example.com', password: 'wrong' },
        { requestId: 'req', ip: '127.0.0.1', reply, sameSite: 'strict' },
      ),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(mail.sendLoginChallengeEmail).not.toHaveBeenCalled();
    expect(reply.setCookie).not.toHaveBeenCalled();
  });
});
