import { ValidationPipe } from '@nestjs/common';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { Test, TestingModule } from '@nestjs/testing';
import fastifyCookie from '@fastify/cookie';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import request from 'supertest';
import { DataSource } from 'typeorm';
import {
  initializeTransactionalContext,
  StorageDriver,
} from 'typeorm-transactional';

import { AppModule } from '../src/core/app/app.module';
import { ConfigService } from '../src/core/config/config.service';
import { AuthCryptoService } from '../src/modules/auth/auth-crypto.service';
import { User, UserStatus } from '../src/modules/users/entities/user.entity';

const USER_ROLE_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ROLE_ID = '22222222-2222-4222-8222-222222222222';
const PHOTO_BYTES = Buffer.from('RIFFWEBPTEST');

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

describe('User profile view (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let config: ConfigService;
  let passwordHash: string;
  let photoDir: string;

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
    await app.register(fastifyCookie, { secret: config.get('COOKIE_SECRET') });
    await app.init();
    await app.getHttpAdapter().getInstance().ready();
    dataSource = moduleFixture.get(DataSource);
    passwordHash = await moduleFixture
      .get(AuthCryptoService)
      .hashPassword('Password1');
    photoDir = config.get('PHOTO_LOCAL_DIR') ?? 'var/photos';
    await mkdir(photoDir, { recursive: true });
  }, 60000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  beforeEach(async () => {
    await dataSource.query(
      'TRUNCATE TABLE "user_deletion_receipts", "user_roles", "login_attempts", "registration_attempts", "users" RESTART IDENTITY CASCADE',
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
      `INSERT INTO "user_roles" ("user_id", "role_id") VALUES ($1, $2)
       ON CONFLICT DO NOTHING`,
      [userId, roleId],
    );
    await dataSource.query(
      `UPDATE "rbac_policy_state" SET "version" = "version" + 1 WHERE "id" = 1`,
    );
  }

  async function login(email: string): Promise<string> {
    const res = await request(app.getHttpServer())
      .post('/auth/login')
      .send({ email, password: 'Password1' })
      .expect(204);
    return accessCookie(res);
  }

  it('rejects a malformed userId before authentication', async () => {
    const rejected = await request(app.getHttpServer())
      .get('/users/bad!')
      .expect(400);
    expect(responseBody<{ statusCode: number }>(rejected).statusCode).toBe(400);
  });

  it('returns the caller profile and hides secrets', async () => {
    const user = await createUser('self@example.com');
    await grant(user.id, USER_ROLE_ID);
    const cookie = await login(user.email);

    const res = await request(app.getHttpServer())
      .get(`/users/${user.id}`)
      .set('Cookie', cookie)
      .expect(200);
    const body = responseBody<Record<string, unknown>>(res);
    expect(Object.keys(body).sort()).toEqual(
      [
        'createdAt',
        'displayName',
        'email',
        'id',
        'photoUrl',
        'status',
        'updatedAt',
      ].sort(),
    );
    expect(body).toEqual(
      expect.objectContaining({
        id: user.id,
        email: 'self@example.com',
        displayName: null,
        photoUrl: null,
        status: 'active',
      }),
    );
    expect(JSON.stringify(body)).not.toContain('password');
    expect(JSON.stringify(body)).not.toContain('photo_key');
  });

  it('denies missing read before lookup and foreign read without read_any', async () => {
    const reader = await createUser('reader@example.com');
    const stranger = await createUser('stranger@example.com');
    const outsider = await createUser('outsider@example.com');
    await grant(reader.id, USER_ROLE_ID);
    const readerCookie = await login(reader.email);
    const outsiderCookie = await login(outsider.email);
    const missing = '11111111-1111-4111-8111-111111111199';

    const noRead = await request(app.getHttpServer())
      .get(`/users/${missing}`)
      .set('Cookie', outsiderCookie)
      .expect(403);
    expect(responseBody<{ code: string }>(noRead).code).toBe(
      'permission_denied',
    );

    const noAny = await request(app.getHttpServer())
      .get(`/users/${missing}`)
      .set('Cookie', readerCookie)
      .expect(403);
    expect(responseBody<{ code: string }>(noAny).code).toBe(
      'permission_denied',
    );

    await request(app.getHttpServer())
      .get(`/users/${stranger.id}`)
      .set('Cookie', readerCookie)
      .expect(403);
  });

  it('lets read_any see every target status and returns 404 after admission', async () => {
    const admin = await createUser('admin-view@example.com');
    await grant(admin.id, ADMIN_ROLE_ID);
    const cookie = await login(admin.email);
    const missing = '11111111-1111-4111-8111-111111111198';

    await request(app.getHttpServer())
      .get(`/users/${missing}`)
      .set('Cookie', cookie)
      .expect(404);

    for (const status of [
      UserStatus.PENDING,
      UserStatus.ACTIVE,
      UserStatus.BLOCKED,
      UserStatus.DELETING,
      UserStatus.DELETED,
    ]) {
      const target = await createUser(`${status}@example.com`, status);
      const res = await request(app.getHttpServer())
        .get(`/users/${target.id}`)
        .set('Cookie', cookie)
        .expect(200);
      expect(responseBody<{ status: string }>(res).status).toBe(status);
    }
  });

  it('serves a protected photo and hides deleting photos', async () => {
    const owner = await createUser('photo-owner@example.com');
    const admin = await createUser('photo-admin@example.com');
    await grant(owner.id, USER_ROLE_ID);
    await grant(admin.id, ADMIN_ROLE_ID);
    await writeFile(join(photoDir, 'owner.webp'), PHOTO_BYTES);
    await dataSource
      .getRepository(User)
      .update(
        { id: owner.id },
        { photoKey: 'owner.webp', displayName: 'Owner' },
      );

    const ownerCookie = await login(owner.email);
    const profile = await request(app.getHttpServer())
      .get(`/users/${owner.id}`)
      .set('Cookie', ownerCookie)
      .expect(200);
    expect(
      responseBody<{ photoUrl: string; displayName: string }>(profile),
    ).toEqual(
      expect.objectContaining({
        displayName: 'Owner',
        photoUrl: `${config.get('PUBLIC_API_BASE_URL')}/users/${owner.id}/photo`,
      }),
    );

    const photo = await request(app.getHttpServer())
      .get(`/users/${owner.id}/photo`)
      .set('Cookie', ownerCookie)
      .expect(200);
    expect(photo.headers['content-type']).toContain('image/webp');
    expect(photo.headers['x-content-type-options']).toBe('nosniff');
    expect(photo.headers['cache-control']).toBe('private, max-age=300');
    expect(Buffer.from(photo.body as Buffer).equals(PHOTO_BYTES)).toBe(true);

    await dataSource
      .getRepository(User)
      .update({ id: owner.id }, { status: UserStatus.DELETING });
    const adminCookie = await login(admin.email);
    const hidden = await request(app.getHttpServer())
      .get(`/users/${owner.id}`)
      .set('Cookie', adminCookie)
      .expect(200);
    expect(
      responseBody<{ photoUrl: string | null }>(hidden).photoUrl,
    ).toBeNull();
    await request(app.getHttpServer())
      .get(`/users/${owner.id}/photo`)
      .set('Cookie', adminCookie)
      .expect(404);
  });

  it('returns 404 when a photo is unset and 503 when the object is missing', async () => {
    const user = await createUser('no-photo@example.com');
    await grant(user.id, USER_ROLE_ID);
    const cookie = await login(user.email);

    await request(app.getHttpServer())
      .get(`/users/${user.id}/photo`)
      .set('Cookie', cookie)
      .expect(404);

    await dataSource
      .getRepository(User)
      .update({ id: user.id }, { photoKey: 'gone.webp' });
    await request(app.getHttpServer())
      .get(`/users/${user.id}/photo`)
      .set('Cookie', cookie)
      .expect(503);
  });
});
