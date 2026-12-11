process.env.THROTTLE_REGISTER_LIMIT = '100';

import { ValidationPipe } from '@nestjs/common';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { Test, TestingModule } from '@nestjs/testing';
import request from 'supertest';
import { DataSource } from 'typeorm';
import {
  initializeTransactionalContext,
  StorageDriver,
} from 'typeorm-transactional';

import { AppModule } from '../src/core/app/app.module';
import { ConfigService } from '../src/core/config/config.service';
import {
  ConfirmationMethod,
  RegistrationAttempt,
} from '../src/modules/auth/entities/registration-attempt.entity';
import {
  MailService,
  SendConfirmationEmailParams,
} from '../src/modules/auth/mail.service';
import { User, UserStatus } from '../src/modules/users/entities/user.entity';

interface PublicUserBody {
  id: string;
  email: string;
  status: UserStatus;
  password?: string;
  passwordHash?: string;
}

interface ConfirmationBody {
  confirmationRequired: boolean;
  method: ConfirmationMethod;
  attemptId: string;
  expiresInSeconds: number;
  resendAfterSeconds: number;
}

function responseBody<T>(res: { body: unknown }): T {
  return res.body as T;
}

describe('Auth Registration (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let mailService: MailService;
  let configService: ConfigService;

  beforeAll(async () => {
    initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });

    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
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

    await app.init();
    await app.getHttpAdapter().getInstance().ready();

    dataSource = moduleFixture.get(DataSource);
    mailService = moduleFixture.get(MailService);
    configService = moduleFixture.get(ConfigService);
  }, 60000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  beforeEach(async () => {
    await dataSource.query(
      'TRUNCATE TABLE "registration_attempts", "users" RESTART IDENTITY CASCADE',
    );
    jest.restoreAllMocks();
  });

  describe('Validation (400 Bad Request)', () => {
    it('should reject invalid email and weak passwords', async () => {
      await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'not-an-email', password: 'Password1' })
        .expect(400);

      // Короче 8 символов
      await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'valid@example.com', password: 'Pass1' })
        .expect(400);

      // Без цифр
      await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'valid@example.com', password: 'OnlyLettersPassword' })
        .expect(400);

      // Без букв
      await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'valid@example.com', password: '1234567890' })
        .expect(400);
    });

    it('should accept unicode letters and preserve leading/trailing spaces in password', async () => {
      jest.spyOn(configService, 'get').mockImplementation((key) => {
        if (key === 'AUTH_REGISTER_CONFIRMATION_ENABLED') return false as never;
        return process.env[key] as never;
      });

      const res = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: '  Кириллица+Tag@Example.COM ', password: ' Пароль1 ' })
        .expect(201);

      const body = responseBody<PublicUserBody>(res);

      expect(body).toEqual({
        id: expect.any(String) as string,
        email: 'кириллица+tag@example.com',
        status: UserStatus.ACTIVE,
      });

      // Проверяем, что пароль в БД сохранён в виде медленного хеша Argon2id, а не в открытом виде
      const savedUser = await dataSource
        .getRepository(User)
        .findOneByOrFail({ id: body.id });
      expect(savedUser.passwordHash).toMatch(/^\$argon2id\$/);
    });
  });

  describe('Registration without confirmation (201 Created)', () => {
    it('should immediately create an active user and reject duplicate email with 409', async () => {
      jest.spyOn(configService, 'get').mockImplementation((key) => {
        if (key === 'AUTH_REGISTER_CONFIRMATION_ENABLED') return false as never;
        return process.env[key] as never;
      });

      const firstRes = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'active@example.com', password: 'Password1' })
        .expect(201);

      const firstBody = responseBody<PublicUserBody>(firstRes);

      expect(firstBody.status).toBe(UserStatus.ACTIVE);
      expect(firstBody.password).toBeUndefined();
      expect(firstBody.passwordHash).toBeUndefined();

      // Повторная регистрация на тот же email -> 409 Conflict
      await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'ACTIVE@example.com', password: 'Password2' })
        .expect(409);
    });
  });

  describe('Registration with OTP confirmation (202 -> 200)', () => {
    it('should complete full OTP registration flow and enforce 5-attempt limit', async () => {
      let sentCode = '';
      jest
        .spyOn(
          mailService as unknown as {
            dispatchToProvider: (
              p: SendConfirmationEmailParams,
            ) => Promise<void>;
          },
          'dispatchToProvider',
        )
        .mockImplementation((params) => {
          sentCode = params.secret;
          return Promise.resolve();
        });

      // 1. Регистрация -> 202 Accepted
      const regRes = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'otp@example.com', password: 'Password1' })
        .expect(202);

      const regBody = responseBody<ConfirmationBody>(regRes);

      expect(regBody).toEqual({
        confirmationRequired: true,
        method: ConfirmationMethod.OTP,
        attemptId: expect.any(String) as string,
        expiresInSeconds: 600,
        resendAfterSeconds: 60,
      });
      expect(sentCode).toMatch(/^\d{6}$/);

      // 2. Попытка подтвердить неверным кодом -> 400
      await request(app.getHttpServer())
        .post('/auth/register/confirm')
        .send({ attemptId: regBody.attemptId, code: '000000' })
        .expect(400);

      // 3. Подтверждение верным кодом -> 200 OK
      const confirmRes = await request(app.getHttpServer())
        .post('/auth/register/confirm')
        .send({ attemptId: regBody.attemptId, code: sentCode })
        .expect(200);

      const confirmBody = responseBody<PublicUserBody>(confirmRes);

      expect(confirmBody).toEqual({
        id: expect.any(String) as string,
        email: 'otp@example.com',
        status: UserStatus.ACTIVE,
      });

      // 4. Повторное использование погашенного кода -> 400
      await request(app.getHttpServer())
        .post('/auth/register/confirm')
        .send({ attemptId: regBody.attemptId, code: sentCode })
        .expect(400);
    });

    it('should burn OTP attempt after 5 wrong tries and return 429 on 6th', async () => {
      let sentCode = '';
      jest
        .spyOn(
          mailService as unknown as {
            dispatchToProvider: (
              p: SendConfirmationEmailParams,
            ) => Promise<void>;
          },
          'dispatchToProvider',
        )
        .mockImplementation((params) => {
          sentCode = params.secret;
          return Promise.resolve();
        });

      const regRes = await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'brute@example.com', password: 'Password1' })
        .expect(202);

      const regBody = responseBody<ConfirmationBody>(regRes);
      const wrongCode = sentCode === '111111' ? '222222' : '111111';

      // 5 неверных попыток подряд возвращают 400
      for (let i = 0; i < 5; i++) {
        await request(app.getHttpServer())
          .post('/auth/register/confirm')
          .send({ attemptId: regBody.attemptId, code: wrongCode })
          .expect(400);
      }

      // 6-я попытка даже с верным кодом отклоняется как исчерпанный лимит (429)
      await request(app.getHttpServer())
        .post('/auth/register/confirm')
        .send({ attemptId: regBody.attemptId, code: sentCode })
        .expect(429);
    });
  });

  describe('Resend and Mail failure (503)', () => {
    it('should keep pending user if email fails with 503 and allow resend after cooldown', async () => {
      jest
        .spyOn(
          mailService as unknown as {
            dispatchToProvider: (
              p: SendConfirmationEmailParams,
            ) => Promise<void>;
          },
          'dispatchToProvider',
        )
        .mockRejectedValueOnce(new Error('SMTP connection timeout'));

      // 1. Почта упала -> 503
      await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'mailfail@example.com', password: 'Password1' })
        .expect(503);

      // Запись pending осталась в БД, повторный register вернёт 409
      await request(app.getHttpServer())
        .post('/auth/register')
        .send({ email: 'mailfail@example.com', password: 'Password1' })
        .expect(409);

      // 2. Сразу вызвать resend нельзя (не прошло 60 секунд) -> 429
      await request(app.getHttpServer())
        .post('/auth/register/resend')
        .send({ email: 'mailfail@example.com' })
        .expect(429);

      // 3. Сдвигаем lastSentAt в прошлое на 61 секунду и повторяем resend -> 202
      await dataSource
        .getRepository(RegistrationAttempt)
        .createQueryBuilder()
        .update()
        .set({ lastSentAt: () => "NOW() - INTERVAL '61 seconds'" })
        .execute();

      let resentCode = '';
      jest
        .spyOn(
          mailService as unknown as {
            dispatchToProvider: (
              p: SendConfirmationEmailParams,
            ) => Promise<void>;
          },
          'dispatchToProvider',
        )
        .mockImplementation((params) => {
          resentCode = params.secret;
          return Promise.resolve();
        });

      const resendRes = await request(app.getHttpServer())
        .post('/auth/register/resend')
        .send({ email: 'mailfail@example.com' })
        .expect(202);

      const resendBody = responseBody<ConfirmationBody>(resendRes);

      expect(resentCode).toMatch(/^\d{6}$/);

      // Подтверждаем новым кодом -> 200 OK
      await request(app.getHttpServer())
        .post('/auth/register/confirm')
        .send({ attemptId: resendBody.attemptId, code: resentCode })
        .expect(200);
    });
  });
});
