import { ValidationPipe } from '@nestjs/common';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { Test, TestingModule } from '@nestjs/testing';
import fastifyCookie from '@fastify/cookie';
import request from 'supertest';
import { DataSource } from 'typeorm';
import {
  initializeTransactionalContext,
  StorageDriver,
} from 'typeorm-transactional';

import { AppModule } from '../src/core/app/app.module';
import { ConfigService } from '../src/core/config/config.service';
import { signHs256 } from '../src/core/jwt/jwt-hs256';
import { AuthCryptoService } from '../src/modules/auth/auth-crypto.service';
import { RbacAssignmentService } from '../src/modules/authorization/rbac-assignment.service';
import { User, UserStatus } from '../src/modules/users/entities/user.entity';

const USER_ROLE_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ROLE_ID = '22222222-2222-4222-8222-222222222222';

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

function responseBody<T>(res: { body: unknown }): T {
  return res.body as T;
}

function accessCookie(res: { headers: Record<string, unknown> }): string {
  const line = cookieLines(res).find((item) =>
    item.startsWith('access_token='),
  );
  return line?.split(';')[0] ?? '';
}

describe('Authorization (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let crypto: AuthCryptoService;
  let config: ConfigService;
  let assignments: RbacAssignmentService;
  let passwordHash: string;

  beforeAll(async () => {
    initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication<NestFastifyApplication>(
      new FastifyAdapter(),
    );
    app.useGlobalPipes(
      new ValidationPipe({ whitelist: true, transform: true }),
    );
    config = moduleFixture.get(ConfigService);
    await app.register(fastifyCookie, {
      secret: config.get('COOKIE_SECRET'),
    });
    await app.init();
    await app.getHttpAdapter().getInstance().ready();

    dataSource = moduleFixture.get(DataSource);
    crypto = moduleFixture.get(AuthCryptoService);
    assignments = moduleFixture.get(RbacAssignmentService);
    passwordHash = await crypto.hashPassword('Password1');
  }, 60000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  beforeEach(async () => {
    await dataSource.query(
      'TRUNCATE TABLE "user_deletion_receipts", "rbac_assignments", "login_attempts", "registration_attempts", "users" RESTART IDENTITY CASCADE',
    );
  });

  async function createUser(
    email: string,
    status = UserStatus.ACTIVE,
  ): Promise<User> {
    return dataSource.getRepository(User).save({
      email,
      passwordHash,
      status,
    });
  }

  async function grant(userId: string, roleId: string): Promise<void> {
    await dataSource.query(
      `INSERT INTO "rbac_assignments" ("user_id", "role_id") VALUES ($1, $2)
       ON CONFLICT DO NOTHING`,
      [userId, roleId],
    );
    await dataSource.query(
      `UPDATE "rbac_policy" SET "version" = "version" + 1 WHERE "id" = 1`,
    );
  }

  async function login(email: string): Promise<string> {
    const res = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email, password: 'Password1' })
      .expect(204);
    return accessCookie(res);
  }

  it('keeps login public when the access cookie is invalid', async () => {
    await createUser('public@example.com');
    await request(app.getHttpServer())
      .post('/auth/login')
      .set('Cookie', 'access_token=not-a-jwt')
      .send({ email: 'public@example.com', password: 'Password1' })
      .expect(204);
  });

  it('returns 401 before RBAC for a missing, bad, expired or inactive access', async () => {
    const user = await createUser('session@example.com');
    await grant(user.id, USER_ROLE_ID);
    const missing = await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .expect(401);
    expect(missing.body).toEqual({
      statusCode: 401,
      code: 'invalid_session',
      message: 'Invalid session',
    });

    const malformed = await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .set('Cookie', 'access_token=not-a-jwt')
      .expect(401);
    expect(responseBody<{ code: string }>(malformed).code).toBe(
      'invalid_session',
    );

    const cookie = await login(user.email);
    const token = cookie.slice('access_token='.length);
    const tampered = `${token.slice(0, -2)}aa`;
    await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .set('Cookie', `access_token=${tampered}`)
      .expect(401);

    const now = Math.floor(Date.now() / 1000);
    const expired = signHs256(
      {
        sub: user.id,
        iss: config.get('JWT_ISSUER'),
        aud: config.get('JWT_AUDIENCE'),
        iat: now - 120,
        exp: now - 60,
        token_use: 'access',
      },
      config.get('JWT_ACCESS_SECRET'),
    );
    await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .set('Cookie', `access_token=${expired}`)
      .expect(401);

    const refresh = signHs256(
      {
        sub: user.id,
        iss: config.get('JWT_ISSUER'),
        aud: config.get('JWT_AUDIENCE'),
        iat: now,
        exp: now + 3600,
        token_use: 'refresh',
      },
      config.get('JWT_REFRESH_SECRET'),
    );
    await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .set('Cookie', `access_token=${refresh}`)
      .expect(401);

    await dataSource
      .getRepository(User)
      .update({ id: user.id }, { status: UserStatus.BLOCKED });
    await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .set('Cookie', cookie)
      .expect(401);
  });

  it('denies rbac@manage until the role is assigned, without a new JWT', async () => {
    const user = await createUser('admin@example.com');
    await grant(user.id, USER_ROLE_ID);
    const cookie = await login(user.email);

    const denied = await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .set('Cookie', cookie)
      .expect(403);
    expect(denied.body).toEqual({
      statusCode: 403,
      code: 'permission_denied',
      message: 'Permission denied',
    });

    await grant(user.id, ADMIN_ROLE_ID);
    await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .set('Cookie', cookie)
      .expect(204);
  });

  it('does not look up a missing user without permission, and checks ownership after permission', async () => {
    const owner = await createUser('owner@example.com');
    const stranger = await createUser('stranger@example.com');
    const outsider = await createUser('outsider@example.com');
    await grant(owner.id, USER_ROLE_ID);
    await grant(stranger.id, USER_ROLE_ID);
    const ownerCookie = await login(owner.email);
    const outsiderCookie = await login(outsider.email);
    const missing = '11111111-1111-4111-8111-111111111199';

    const forbidden = await request(app.getHttpServer())
      .delete(`/users/${missing}`)
      .set('Cookie', outsiderCookie)
      .expect(403);
    expect(responseBody<{ code: string }>(forbidden).code).toBe(
      'permission_denied',
    );

    const notFound = await request(app.getHttpServer())
      .delete(`/users/${missing}`)
      .set('Cookie', ownerCookie)
      .expect(404);
    expect(responseBody<{ statusCode: number }>(notFound).statusCode).toBe(404);

    const notOwner = await request(app.getHttpServer())
      .delete(`/users/${stranger.id}`)
      .set('Cookie', ownerCookie)
      .expect(403);
    expect(responseBody<{ code: string }>(notOwner).code).toBe(
      'ownership_denied',
    );
    expect(
      await dataSource.getRepository(User).findOneBy({ id: stranger.id }),
    ).not.toBeNull();

    await request(app.getHttpServer())
      .delete(`/users/${owner.id}`)
      .set('Cookie', ownerCookie)
      .expect(204);
  });

  it('accepts a deletion receipt without an access cookie and rejects a foreign one', async () => {
    const user = await createUser('receipt@example.com');
    const secret = 'receipt-secret';
    await dataSource.query(
      `INSERT INTO "user_deletion_receipts" ("user_id", "secret_hash") VALUES ($1, $2)`,
      [user.id, crypto.computeLoginChallengeHmac(secret)],
    );

    const wrong = await request(app.getHttpServer())
      .delete(`/users/${user.id}`)
      .set('Deletion-Receipt', 'other-secret')
      .expect(403);
    expect(responseBody<{ code: string }>(wrong).code).toBe('ownership_denied');

    await request(app.getHttpServer())
      .delete(`/users/${user.id}`)
      .set('Deletion-Receipt', secret)
      .expect(204);
  });

  it('rejects a cross-origin delete after access when the CSRF header is missing', async () => {
    const user = await createUser('csrf@example.com');
    await grant(user.id, USER_ROLE_ID);
    const cookie = await login(user.email);

    const rejected = await request(app.getHttpServer())
      .delete(`/users/${user.id}`)
      .set('Cookie', cookie)
      .set('Origin', 'https://evil.example')
      .expect(403);
    expect(responseBody<{ code: string }>(rejected).code).toBe('csrf_rejected');
    expect(
      await dataSource.getRepository(User).findOneBy({ id: user.id }),
    ).not.toBeNull();
  });

  it('returns 503 and ignores the previous snapshot when the policy row disappears', async () => {
    const user = await createUser('policy@example.com');
    await grant(user.id, ADMIN_ROLE_ID);
    const cookie = await login(user.email);
    await request(app.getHttpServer())
      .get('/rbac/manage-check')
      .set('Cookie', cookie)
      .expect(204);

    await dataSource.query(`DELETE FROM "rbac_policy"`);
    try {
      const down = await request(app.getHttpServer())
        .get('/rbac/manage-check')
        .set('Cookie', cookie)
        .expect(503);
      expect(responseBody<{ code: string }>(down).code).toBe(
        'authorization_unavailable',
      );
    } finally {
      await dataSource.query(
        `INSERT INTO "rbac_policy" ("id", "version") VALUES (1, 1)`,
      );
    }
  });

  it('assigns the user role during registration', async () => {
    const readConfig = config.get.bind(config) as ConfigService['get'];
    jest.spyOn(config, 'get').mockImplementation((key) => {
      if (key === 'AUTH_REGISTER_CONFIRMATION_ENABLED') {
        return false as never;
      }
      return readConfig(key);
    });

    const res = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'new-role@example.com', password: 'Password1' })
      .expect(201);

    const created = responseBody<{ id: string }>(res);
    const rows = await dataSource.query<{ name: string }[]>(
      `SELECT r."name" AS name
       FROM "rbac_assignments" a
       JOIN "rbac_roles" r ON r."id" = a."role_id"
       WHERE a."user_id" = $1`,
      [created.id],
    );
    expect(rows.map((row) => row.name)).toContain('user');
    expect(assignments).toBeDefined();
  });
});
