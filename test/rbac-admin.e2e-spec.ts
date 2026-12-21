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
import { AuthCryptoService } from '../src/modules/auth/auth-crypto.service';
import { RbacSnapshotService } from '../src/modules/authorization/rbac-snapshot.service';
import { User, UserStatus } from '../src/modules/users/entities/user.entity';

const USER_ROLE_ID = '11111111-1111-4111-8111-111111111111';
const ADMIN_ROLE_ID = '22222222-2222-4222-8222-222222222222';
const USERS_PERMISSION_ID = '33333333-3333-4333-8333-333333333333';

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

describe('RBAC admin (e2e)', () => {
  let app: NestFastifyApplication;
  let dataSource: DataSource;
  let config: ConfigService;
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
    await app.register(fastifyCookie, { secret: config.get('COOKIE_SECRET') });
    await app.init();
    await app.getHttpAdapter().getInstance().ready();
    dataSource = moduleFixture.get(DataSource);
    passwordHash = await moduleFixture
      .get(AuthCryptoService)
      .hashPassword('Password1');
  }, 60000);

  afterAll(async () => {
    if (app) {
      await app.close();
    }
  });

  beforeEach(async () => {
    await dataSource.query(
      `DELETE FROM "rbac_grant_actions"
       WHERE "grant_id" IN (
         SELECT "id" FROM "rbac_grants"
         WHERE "role_id" NOT IN ($1, $2)
       )`,
      [USER_ROLE_ID, ADMIN_ROLE_ID],
    );
    await dataSource.query(
      `DELETE FROM "rbac_grants" WHERE "role_id" NOT IN ($1, $2)`,
      [USER_ROLE_ID, ADMIN_ROLE_ID],
    );
    await dataSource.query(
      `DELETE FROM "rbac_roles" WHERE "id" NOT IN ($1, $2)`,
      [USER_ROLE_ID, ADMIN_ROLE_ID],
    );
    await dataSource.query(
      `DELETE FROM "rbac_permissions" WHERE "id" NOT IN ($1, $2)`,
      [USERS_PERMISSION_ID, '44444444-4444-4444-8444-444444444444'],
    );
    await dataSource.query(
      'TRUNCATE TABLE "user_deletion_receipts", "user_roles", "login_attempts", "registration_attempts", "users" RESTART IDENTITY CASCADE',
    );
  });

  async function createUser(email: string): Promise<User> {
    return dataSource.getRepository(User).save({
      email,
      passwordHash,
      status: UserStatus.ACTIVE,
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

  async function adminCookie(): Promise<string> {
    const admin = await createUser(`admin-${Date.now()}@example.com`);
    await grant(admin.id, ADMIN_ROLE_ID);
    return login(admin.email);
  }

  async function policyVersion(): Promise<number> {
    const rows = await dataSource.query<{ version: number }[]>(
      `SELECT "version" FROM "rbac_policy_state" WHERE "id" = 1`,
    );
    return Number(rows[0]?.version ?? 0);
  }

  it('forbids policy management without rbac@manage and allows it with the admin role', async () => {
    const user = await createUser('plain@example.com');
    await grant(user.id, USER_ROLE_ID);
    const userCookie = await login(user.email);
    await request(app.getHttpServer())
      .get('/admin/rbac/roles')
      .set('Cookie', userCookie)
      .expect(403);

    const cookie = await adminCookie();
    const created = await request(app.getHttpServer())
      .post('/admin/rbac/roles')
      .set('Cookie', cookie)
      .send({ name: ' Editor ', description: '  ' })
      .expect(201);
    expect(
      responseBody<{ name: string; description: string | null }>(created),
    ).toEqual(expect.objectContaining({ name: 'editor', description: null }));
  });

  it('keeps the policy version when a duplicate role name rolls back', async () => {
    const cookie = await adminCookie();
    await request(app.getHttpServer())
      .post('/admin/rbac/roles')
      .set('Cookie', cookie)
      .send({ name: 'auditor' })
      .expect(201);
    const version = await policyVersion();
    await request(app.getHttpServer())
      .post('/admin/rbac/roles')
      .set('Cookie', cookie)
      .send({ name: 'AUDITOR' })
      .expect(409);
    expect(await policyVersion()).toBe(version);
  });

  it('allows an action from any assigned role and treats all actions as current and future', async () => {
    const cookie = await adminCookie();
    const reader = responseBody<{ id: string }>(
      await request(app.getHttpServer())
        .post('/admin/rbac/roles')
        .set('Cookie', cookie)
        .send({ name: 'reader' })
        .expect(201),
    );
    const remover = responseBody<{ id: string }>(
      await request(app.getHttpServer())
        .post('/admin/rbac/roles')
        .set('Cookie', cookie)
        .send({ name: 'remover' })
        .expect(201),
    );
    await request(app.getHttpServer())
      .post('/admin/rbac/grants')
      .set('Cookie', cookie)
      .send({
        roleId: reader.id,
        permissionId: USERS_PERMISSION_ID,
        actions: ['read'],
      })
      .expect(201);
    const broad = responseBody<{ allActions: boolean; actions: string[] }>(
      await request(app.getHttpServer())
        .post('/admin/rbac/grants')
        .set('Cookie', cookie)
        .send({ roleId: remover.id, permissionId: USERS_PERMISSION_ID })
        .expect(201),
    );
    expect(broad).toEqual(
      expect.objectContaining({ allActions: true, actions: [] }),
    );

    const person = await createUser('person@example.com');
    await request(app.getHttpServer())
      .put(`/admin/rbac/users/${person.id}/roles`)
      .set('Cookie', cookie)
      .send({ roleIds: [reader.id, remover.id] })
      .expect(200);
    const personCookie = await login(person.email);
    await request(app.getHttpServer())
      .delete('/users/11111111-1111-4111-8111-111111111199')
      .set('Cookie', personCookie)
      .expect(404);

    const narrow = await createUser('narrow@example.com');
    await request(app.getHttpServer())
      .put(`/admin/rbac/users/${narrow.id}/roles`)
      .set('Cookie', cookie)
      .send({ roleIds: [reader.id] })
      .expect(200);
    const narrowCookie = await login(narrow.email);
    await request(app.getHttpServer())
      .delete('/users/11111111-1111-4111-8111-111111111199')
      .set('Cookie', narrowCookie)
      .expect(403);
  });

  it('covers a newly added action only for an all-actions grant', async () => {
    const cookie = await adminCookie();
    const permission = responseBody<{ id: string }>(
      await request(app.getHttpServer())
        .post('/admin/rbac/permissions')
        .set('Cookie', cookie)
        .send({ name: 'notes', actions: ['read'] })
        .expect(201),
    );
    const broadRole = responseBody<{ id: string }>(
      await request(app.getHttpServer())
        .post('/admin/rbac/roles')
        .set('Cookie', cookie)
        .send({ name: 'notes-all' })
        .expect(201),
    );
    const narrowRole = responseBody<{ id: string }>(
      await request(app.getHttpServer())
        .post('/admin/rbac/roles')
        .set('Cookie', cookie)
        .send({ name: 'notes-read' })
        .expect(201),
    );
    await request(app.getHttpServer())
      .post('/admin/rbac/grants')
      .set('Cookie', cookie)
      .send({ roleId: broadRole.id, permissionId: permission.id })
      .expect(201);
    await request(app.getHttpServer())
      .post('/admin/rbac/grants')
      .set('Cookie', cookie)
      .send({
        roleId: narrowRole.id,
        permissionId: permission.id,
        actions: ['read'],
      })
      .expect(201);
    await request(app.getHttpServer())
      .put(`/admin/rbac/permissions/${permission.id}`)
      .set('Cookie', cookie)
      .send({ name: 'notes', actions: ['read', 'archive'] })
      .expect(200);

    const broadUser = await createUser('notes-all@example.com');
    const narrowUser = await createUser('notes-read@example.com');
    await request(app.getHttpServer())
      .put(`/admin/rbac/users/${broadUser.id}/roles`)
      .set('Cookie', cookie)
      .send({ roleIds: [broadRole.id, ADMIN_ROLE_ID] })
      .expect(200);
    await request(app.getHttpServer())
      .put(`/admin/rbac/users/${narrowUser.id}/roles`)
      .set('Cookie', cookie)
      .send({ roleIds: [narrowRole.id] })
      .expect(200);

    const snapshot = app.get(RbacSnapshotService);
    await expect(
      snapshot.authorize(broadUser.id, 'notes', 'archive', 'req', 'probe'),
    ).resolves.toBe('allow');
    await expect(
      snapshot.authorize(narrowUser.id, 'notes', 'archive', 'req', 'probe'),
    ).resolves.toBe('deny');
  });

  it('rejects removing the last rbac@manage holder and an empty role list blocks access', async () => {
    const admin = await createUser('last-admin@example.com');
    await grant(admin.id, ADMIN_ROLE_ID);
    const cookie = await login(admin.email);
    await request(app.getHttpServer())
      .put(`/admin/rbac/users/${admin.id}/roles`)
      .set('Cookie', cookie)
      .send({ roleIds: [] })
      .expect(409);

    const subject = await createUser('subject@example.com');
    await grant(subject.id, USER_ROLE_ID);
    await request(app.getHttpServer())
      .put(`/admin/rbac/users/${subject.id}/roles`)
      .set('Cookie', cookie)
      .send({ roleIds: [] })
      .expect(200);
    const subjectCookie = await login(subject.email);
    await request(app.getHttpServer())
      .delete(`/users/${subject.id}`)
      .set('Cookie', subjectCookie)
      .expect(403);
  });

  it('does not assign user to pending registration and assigns it when the user is active', async () => {
    const readConfig = config.get.bind(config) as ConfigService['get'];
    jest.spyOn(config, 'get').mockImplementation((key) => {
      if (key === 'AUTH_REGISTER_CONFIRMATION_ENABLED') {
        return true as never;
      }
      return readConfig(key);
    });
    await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'pending-role@example.com', password: 'Password1' })
      .expect(202);
    const pendingRows = await dataSource.query<{ count: string }[]>(
      `SELECT COUNT(*)::text AS count
       FROM "user_roles" ur
       JOIN "users" u ON u."id" = ur."user_id"
       WHERE u."email" = 'pending-role@example.com'`,
    );
    expect(Number(pendingRows[0]?.count ?? 0)).toBe(0);

    jest.spyOn(config, 'get').mockImplementation((key) => {
      if (key === 'AUTH_REGISTER_CONFIRMATION_ENABLED') {
        return false as never;
      }
      return readConfig(key);
    });
    const active = await request(app.getHttpServer())
      .post('/auth/register')
      .send({ email: 'active-role@example.com', password: 'Password1' })
      .expect(201);
    const activeId = responseBody<{ id: string }>(active).id;
    const roles = await dataSource.query<{ name: string }[]>(
      `SELECT r."name" AS name FROM "user_roles" ur
       JOIN "rbac_roles" r ON r."id" = ur."role_id"
       WHERE ur."user_id" = $1`,
      [activeId],
    );
    expect(roles.map((row) => row.name)).toContain('user');
  });
});
