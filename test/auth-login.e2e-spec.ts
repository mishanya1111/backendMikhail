import {
  Controller,
  Get,
  Module,
  Req,
  UseGuards,
  ValidationPipe,
} from '@nestjs/common';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { Test, TestingModule } from '@nestjs/testing';
import fastifyCookie from '@fastify/cookie';
import { ThrottlerStorage } from '@nestjs/throttler';
import request from 'supertest';
import { DataSource } from 'typeorm';
import {
  initializeTransactionalContext,
  StorageDriver,
} from 'typeorm-transactional';

import { AppModule } from '../src/core/app/app.module';
import { ConfigService } from '../src/core/config/config.service';
import { AccessAuthGuard } from '../src/modules/auth/access-auth.guard';
import { AuthCryptoService } from '../src/modules/auth/auth-crypto.service';
import {
  LoginChallengeEmailParams,
  MailService,
} from '../src/core/mail/mail.service';
import { LoginAttempt } from '../src/modules/auth/entities/login-attempt.entity';
import { LoginFailureLimitService } from '../src/modules/auth/login-failure-limit.service';
import { AuthModule } from '../src/modules/auth/auth.module';
import { User, UserStatus } from '../src/modules/users/entities/user.entity';

import { Public } from '../src/modules/authorization/operation.declaration';

@Controller('auth-test')
@Public()
class AuthProbeController {
  @Get('session')
  @UseGuards(AccessAuthGuard)
  session(@Req() req: { authUserId: string }) {
    return { userId: req.authUserId };
  }
}

@Module({
  imports: [AuthModule],
  controllers: [AuthProbeController],
})
class AuthProbeModule {}

const invalidCredentials = {
  statusCode: 401,
  code: 'invalid_credentials',
  message: 'Invalid credentials',
};

const invalidSession = {
  statusCode: 401,
  code: 'invalid_session',
  message: 'Invalid session',
};

interface AttemptBody {
  attemptId: string;
  method: string;
}

interface CodeBody {
  code: string;
  retryAfterSeconds?: number;
}

function responseBody<T>(res: { body: unknown }): T {
  return res.body as T;
}

function cookieLines(res: { headers: Record<string, unknown> }): string[] {
  const raw = res.headers['set-cookie'];
  if (typeof raw === 'string') {
    return [raw];
  }
  if (Array.isArray(raw) && raw.every((item) => typeof item === 'string')) {
    return raw;
  }
  return [];
}

function cookieHeader(lines: string[]): string {
  return lines.map((line) => line.split(';')[0]).join('; ');
}

function expectAuthCookies(lines: string[], sameSite: 'Strict' | 'None') {
  const access = lines.find((line) => line.startsWith('access_token='));
  const refresh = lines.find((line) => line.startsWith('refresh_token='));
  expect(access).toBeDefined();
  expect(refresh).toBeDefined();
  expect(access).toContain('HttpOnly');
  expect(access).toContain('Secure');
  expect(access).toContain(`SameSite=${sameSite}`);
  expect(access).toMatch(/Path=\/(?:;|$)/);
  expect(access).not.toMatch(/Domain=/i);
  expect(access).toContain('Max-Age=900');
  expect(refresh).toContain('Path=/auth/refresh');
  expect(refresh).toContain('Max-Age=2592000');
  expect(refresh).toContain('HttpOnly');
  expect(refresh).toContain('Secure');
  expect(refresh).toContain(`SameSite=${sameSite}`);
  expect(refresh).not.toMatch(/Domain=/i);
}

function resetIpThrottle(storage: object) {
  const candidate = storage as {
    storage?: Map<string, unknown>;
    timeoutIds?: Map<string, Array<ReturnType<typeof setTimeout>>>;
  };
  if (candidate.timeoutIds) {
    for (const ids of candidate.timeoutIds.values()) {
      for (const id of ids) {
        clearTimeout(id);
      }
    }
    candidate.timeoutIds.clear();
  }
  candidate.storage?.clear();
}

describe('Auth login (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let mailService: MailService;
  let configService: ConfigService;
  let cryptoService: AuthCryptoService;
  let failureLimit: LoginFailureLimitService;
  let throttlerStorage: object;
  let passwordHash: string;
  let readConfig: ConfigService['get'];

  beforeAll(async () => {
    initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });

    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule, AuthProbeModule],
    }).compile();

    app = moduleFixture.createNestApplication<NestFastifyApplication>(
      new FastifyAdapter(),
    );
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        transform: true,
      }),
    );

    configService = moduleFixture.get(ConfigService);
    readConfig = configService.get.bind(configService) as ConfigService['get'];
    await app.register(fastifyCookie, {
      secret: configService.get('COOKIE_SECRET'),
    });
    await app.init();
    await app.getHttpAdapter().getInstance().ready();

    dataSource = moduleFixture.get(DataSource);
    mailService = moduleFixture.get(MailService);
    cryptoService = moduleFixture.get(AuthCryptoService);
    failureLimit = moduleFixture.get(LoginFailureLimitService);
    throttlerStorage = moduleFixture.get<object>(ThrottlerStorage);
    passwordHash = await cryptoService.hashPassword('Password1');
  }, 60000);

  afterAll(async () => {
    failureLimit?.clear();
    if (throttlerStorage) {
      resetIpThrottle(throttlerStorage);
    }
    if (app) {
      await app.close();
    }
  });

  beforeEach(async () => {
    await dataSource.query(
      'TRUNCATE TABLE "login_attempts", "registration_attempts", "users" RESTART IDENTITY CASCADE',
    );
    jest.restoreAllMocks();
    failureLimit.clear();
    resetIpThrottle(throttlerStorage);
  });

  async function createUser(
    email: string,
    status: UserStatus = UserStatus.ACTIVE,
    hash = passwordHash,
  ): Promise<User> {
    return dataSource.getRepository(User).save({
      email,
      passwordHash: hash,
      status,
    });
  }

  function enableConfirmation(method?: 'otp' | 'magic_link') {
    jest.spyOn(configService, 'get').mockImplementation((key) => {
      if (key === 'LOGIN_EMAIL_CONFIRMATION_ENABLED') {
        return true as never;
      }
      if (method && key === 'LOGIN_EMAIL_CONFIRMATION_METHOD') {
        return method as never;
      }
      return readConfig(key);
    });
  }

  function captureMail(reject = false) {
    let sent: LoginChallengeEmailParams | undefined;
    jest
      .spyOn(
        mailService as unknown as {
          dispatchLoginEmail: (
            params: LoginChallengeEmailParams,
          ) => Promise<void>;
        },
        'dispatchLoginEmail',
      )
      .mockImplementation((params) => {
        sent = params;
        if (reject) {
          return Promise.reject(new Error('smtp'));
        }
        return Promise.resolve();
      });
    return {
      latest: () => sent,
    };
  }

  async function shiftSent(attemptId: string, interval: string) {
    await dataSource
      .getRepository(LoginAttempt)
      .createQueryBuilder()
      .update()
      .set({ lastSentAt: () => `NOW() - INTERVAL '${interval}'` })
      .where('id = :id', { id: attemptId })
      .execute();
  }

  describe('direct login', () => {
    it('sets both cookies and does not return tokens', async () => {
      await createUser('user@example.com');

      const res = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'user@example.com', password: 'Password1' })
        .expect(204);

      expect(res.text ?? '').not.toContain('eyJ');
      expectAuthCookies(cookieLines(res), 'Strict');
    });

    it('normalizes email and preserves password spaces', async () => {
      const spacedHash = await cryptoService.hashPassword(' Password1 ');
      await createUser('mixed.case@example.com', UserStatus.ACTIVE, spacedHash);

      await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: '  Mixed.Case@Example.COM ', password: ' Password1 ' })
        .expect(204);

      await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'mixed.case@example.com', password: 'Password1' })
        .expect(401);
    });

    it('returns one credentials error for unknown, wrong and inactive users', async () => {
      await createUser('known@example.com');
      const unknown = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'missing@example.com', password: 'Password1' })
        .expect(401);
      const wrong = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'known@example.com', password: 'nope' })
        .expect(401);

      expect(responseBody<typeof invalidCredentials>(unknown)).toEqual(
        invalidCredentials,
      );
      expect(responseBody<typeof invalidCredentials>(wrong)).toEqual(
        responseBody<typeof invalidCredentials>(unknown),
      );
      expect(JSON.stringify(responseBody(unknown))).not.toMatch(
        /missing@example.com|password/i,
      );

      for (const status of [
        UserStatus.PENDING,
        UserStatus.BLOCKED,
        UserStatus.DELETING,
        UserStatus.DELETED,
      ]) {
        const email = `${status}@example.com`;
        await createUser(email, status);
        const res = await request(app.getHttpServer())
          .post('/auth/login')
          .send({ email, password: 'Password1' })
          .expect(401);
        expect(responseBody<typeof invalidCredentials>(res)).toEqual(
          invalidCredentials,
        );
        expect(cookieLines(res)).toHaveLength(0);
      }
    });
  });

  describe('email challenge', () => {
    it('completes OTP login and burns the code after five failures', async () => {
      await createUser('otp@example.com');
      enableConfirmation('otp');
      const mail = captureMail();

      const started = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'otp@example.com', password: 'Password1' })
        .expect(202);

      expect(responseBody<AttemptBody>(started)).toEqual({
        confirmationRequired: true,
        method: 'otp',
        attemptId: expect.any(String) as string,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      const code = mail.latest()?.secret ?? '';
      expect(code).toMatch(/^\d{6}$/);
      expect(cookieLines(started)).toHaveLength(0);

      const wrong = code === '000000' ? '111111' : '000000';
      for (let attempt = 0; attempt < 5; attempt += 1) {
        await request(app.getHttpServer())
          .post('/auth/login/confirm')
          .send({
            attemptId: responseBody<AttemptBody>(started).attemptId,
            code: wrong,
          })
          .expect(400);
      }

      await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({ attemptId: responseBody<AttemptBody>(started).attemptId, code })
        .expect(429);

      await request(app.getHttpServer())
        .post('/auth/login/resend')
        .send({ attemptId: responseBody<AttemptBody>(started).attemptId })
        .expect(429);
    });

    it('confirms a fresh OTP and rejects it after success', async () => {
      await createUser('otp-ok@example.com');
      enableConfirmation('otp');
      const mail = captureMail();

      const started = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'otp-ok@example.com', password: 'Password1' })
        .expect(202);

      const confirmed = await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({
          attemptId: responseBody<AttemptBody>(started).attemptId,
          code: mail.latest()?.secret,
        })
        .expect(204);

      expect(confirmed.text ?? '').not.toContain('eyJ');
      expectAuthCookies(cookieLines(confirmed), 'Strict');

      await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({
          attemptId: responseBody<AttemptBody>(started).attemptId,
          code: mail.latest()?.secret,
        })
        .expect(400);
    });

    it('confirms a magic link and does not count wrong links', async () => {
      await createUser('link@example.com');
      enableConfirmation('magic_link');
      const mail = captureMail();

      const started = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'link@example.com', password: 'Password1' })
        .expect(202);

      const token = mail.latest()?.secret ?? '';
      expect(mail.latest()?.link).toContain(`#${token}`);
      expect(
        token.startsWith(`${responseBody<AttemptBody>(started).attemptId}.`),
      ).toBe(true);

      const wrong = `${responseBody<AttemptBody>(started).attemptId}.${'a'.repeat(43)}`;
      await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({ token: wrong })
        .expect(400);
      await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({ token: wrong })
        .expect(400);

      const attempt = await dataSource
        .getRepository(LoginAttempt)
        .findOneByOrFail({ id: responseBody<AttemptBody>(started).attemptId });
      expect(attempt.attempts).toBe(0);
      expect(attempt.consumedAt).toBeNull();

      const confirmed = await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({ token })
        .expect(204);
      expectAuthCookies(cookieLines(confirmed), 'Strict');
    });

    it('replaces the secret on resend and keeps the original method', async () => {
      await createUser('resend@example.com');
      enableConfirmation('otp');
      const mail = captureMail();

      const started = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'resend@example.com', password: 'Password1' })
        .expect(202);
      const firstSecret = mail.latest()?.secret ?? '';

      await request(app.getHttpServer())
        .post('/auth/login/resend')
        .send({ attemptId: responseBody<AttemptBody>(started).attemptId })
        .expect(429);

      await shiftSent(
        responseBody<AttemptBody>(started).attemptId,
        '61 seconds',
      );
      enableConfirmation('magic_link');
      const resent = await request(app.getHttpServer())
        .post('/auth/login/resend')
        .send({ attemptId: responseBody<AttemptBody>(started).attemptId })
        .expect(202);

      expect(responseBody<AttemptBody>(resent).method).toBe('otp');
      expect(responseBody<AttemptBody>(resent).attemptId).toBe(
        responseBody<AttemptBody>(started).attemptId,
      );
      const secondSecret = mail.latest()?.secret ?? '';
      expect(secondSecret).not.toBe(firstSecret);

      await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({
          attemptId: responseBody<AttemptBody>(started).attemptId,
          code: firstSecret,
        })
        .expect(400);
      await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({
          attemptId: responseBody<AttemptBody>(started).attemptId,
          code: secondSecret,
        })
        .expect(204);
    });

    it('allows resend of an expired challenge and keeps the attempt when SMTP fails', async () => {
      await createUser('mail@example.com');
      enableConfirmation('otp');
      const mail = captureMail(true);

      const failed = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'mail@example.com', password: 'Password1' })
        .expect(503);

      const secret = mail.latest()?.secret ?? '';
      expect(responseBody<Record<string, unknown>>(failed)).toEqual({
        statusCode: 503,
        confirmationRequired: true,
        method: 'otp',
        attemptId: expect.any(String) as string,
        retryAfterSeconds: 60,
      });
      expect(
        JSON.stringify(responseBody<Record<string, unknown>>(failed)),
      ).not.toContain(secret);

      await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'mail@example.com', password: 'Password1' })
        .expect(429);

      await shiftSent(
        responseBody<AttemptBody>(failed).attemptId,
        '11 minutes',
      );
      await request(app.getHttpServer())
        .post('/auth/login/confirm')
        .send({
          attemptId: responseBody<AttemptBody>(failed).attemptId,
          code: secret,
        })
        .expect(400);

      const resentMail = captureMail();
      const resent = await request(app.getHttpServer())
        .post('/auth/login/resend')
        .send({ attemptId: responseBody<AttemptBody>(failed).attemptId })
        .expect(202);
      expect(responseBody<AttemptBody>(resent).method).toBe('otp');
      expect(resentMail.latest()?.secret).not.toBe(secret);
    });
  });

  describe('refresh, logout and access', () => {
    it('rotates cookies without invalidating the previous refresh', async () => {
      await createUser('session@example.com');
      const login = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'session@example.com', password: 'Password1' })
        .expect(204);
      const first = cookieHeader(cookieLines(login));

      const refreshed = await request(app.getHttpServer())
        .post('/auth/refresh')
        .set('Cookie', first)
        .expect(204);
      expectAuthCookies(cookieLines(refreshed), 'Strict');

      await request(app.getHttpServer())
        .post('/auth/refresh')
        .set('Cookie', first)
        .expect(204);

      await request(app.getHttpServer())
        .post('/auth/refresh')
        .send({ refresh_token: 'from-body' })
        .expect(401)
        .expect(invalidSession);
    });

    it('rejects refresh and access when the user is no longer active', async () => {
      const user = await createUser('inactive-session@example.com');
      const login = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: user.email, password: 'Password1' })
        .expect(204);
      const header = cookieHeader(cookieLines(login));

      const session = await request(app.getHttpServer())
        .get('/auth-test/session')
        .set('Cookie', header)
        .expect(200);
      expect(responseBody<{ userId: string }>(session)).toEqual({
        userId: user.id,
      });

      await dataSource
        .getRepository(User)
        .update({ id: user.id }, { status: UserStatus.DELETED });

      const refresh = await request(app.getHttpServer())
        .post('/auth/refresh')
        .set('Cookie', header)
        .expect(401);
      expect(responseBody<typeof invalidSession>(refresh)).toEqual(
        invalidSession,
      );
      expect(cookieLines(refresh).join('')).not.toContain('Max-Age=900');

      await request(app.getHttpServer())
        .get('/auth-test/session')
        .set('Cookie', header)
        .expect(401)
        .expect(invalidSession);

      await request(app.getHttpServer()).get('/auth-test/session').expect(401);
    });

    it('clears both cookies on logout even when they are missing', async () => {
      const empty = await request(app.getHttpServer())
        .post('/auth/logout')
        .expect(204);
      const lines = cookieLines(empty);
      expect(lines.some((line) => line.startsWith('access_token='))).toBe(true);
      expect(lines.some((line) => line.startsWith('refresh_token='))).toBe(
        true,
      );
      expect(lines.join('\n')).toMatch(/Expires=/i);
      expect(lines.join('\n')).not.toMatch(/Domain=/i);

      await createUser('logout@example.com');
      const login = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'logout@example.com', password: 'Password1' })
        .expect(204);
      await request(app.getHttpServer())
        .post('/auth/logout')
        .set('Cookie', cookieHeader(cookieLines(login)))
        .expect(204);
    });
  });

  describe('csrf and rate limits', () => {
    it('rejects an untrusted or unprotected cross-origin login', async () => {
      await createUser('csrf@example.com');

      const missingHeader = await request(app.getHttpServer())
        .post('/auth/login')
        .set('Origin', 'http://localhost:5174')
        .send({ email: 'csrf@example.com', password: 'Password1' })
        .expect(403);
      expect(responseBody<CodeBody>(missingHeader).code).toBe('csrf_rejected');

      const evil = await request(app.getHttpServer())
        .post('/auth/login')
        .set('Origin', 'https://evil.example')
        .set('X-CSRF-Protection', '1')
        .send({ email: 'csrf@example.com', password: 'Password1' })
        .expect(403);
      expect(responseBody<CodeBody>(evil).code).toBe('csrf_rejected');

      const logout = await request(app.getHttpServer())
        .post('/auth/logout')
        .set('Origin', 'https://evil.example')
        .expect(403);
      expect(responseBody<CodeBody>(logout).code).toBe('csrf_rejected');

      const allowed = await request(app.getHttpServer())
        .post('/auth/login')
        .set('Origin', 'http://localhost:5174')
        .set('X-CSRF-Protection', '1')
        .send({ email: 'csrf@example.com', password: 'Password1' })
        .expect(204);
      expectAuthCookies(cookieLines(allowed), 'None');
    });

    it('stops password checks after five failures for the same email and IP', async () => {
      await createUser('limited@example.com');
      for (let attempt = 0; attempt < 5; attempt += 1) {
        await request(app.getHttpServer())
          .post('/auth/login')
          .send({ email: 'limited@example.com', password: 'wrong' })
          .expect(401);
      }

      const blocked = await request(app.getHttpServer())
        .post('/auth/login')
        .send({ email: 'limited@example.com', password: 'Password1' })
        .expect(429);
      expect(responseBody<CodeBody>(blocked).retryAfterSeconds).toEqual(
        expect.any(Number),
      );
      expect(responseBody<CodeBody>(blocked).code).toBe('too_many_requests');
    });

    it('limits login requests per IP', async () => {
      for (let attempt = 0; attempt < 30; attempt += 1) {
        await request(app.getHttpServer())
          .post('/auth/login')
          .send({})
          .expect(400);
      }
      const blocked = await request(app.getHttpServer())
        .post('/auth/login')
        .send({})
        .expect(429);
      expect(responseBody<CodeBody>(blocked).code).toBe('too_many_requests');
    });
  });
});
