import { Injectable } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';

import { ConfigService } from '../../core/config/config.service';

const USER_ROLE = '11111111-1111-4111-8111-111111111111';
const ADMIN_ROLE = '22222222-2222-4222-8222-222222222222';
const USERS_PERMISSION = '33333333-3333-4333-8333-333333333333';
const RBAC_PERMISSION = '44444444-4444-4444-8444-444444444444';
const USER_ACTIONS = [
  'read',
  'read_any',
  'update',
  'update_any',
  'delete',
  'delete_any',
  'list',
];

@Injectable()
export class RbacBootstrapService {
  constructor(
    @InjectDataSource()
    private readonly dataSource: DataSource,
    private readonly configService: ConfigService,
  ) {}

  /**
   * Создаёт роли и разрешения только если политики ещё нет.
   * Повторный запуск ничего не переназначает.
   */
  async ensureInitialPolicy(): Promise<void> {
    const existing = await this.dataSource.query<{ count: string }[]>(
      `SELECT COUNT(*)::text AS count FROM "rbac_roles"`,
    );
    if (Number(existing[0]?.count ?? 0) > 0) {
      return;
    }

    const adminUserId = this.configService.get('RBAC_BOOTSTRAP_ADMIN_USER_ID');
    if (adminUserId) {
      const users = await this.dataSource.query<{ id: string }[]>(
        `SELECT "id" FROM "users" WHERE "id" = $1`,
        [adminUserId],
      );
      if (users.length === 0) {
        throw new Error('Bootstrap admin user does not exist');
      }
    }

    await this.dataSource.transaction(async (manager) => {
      await manager.query(
        `INSERT INTO "rbac_policy_state" ("id", "version") VALUES (1, 1)
         ON CONFLICT ("id") DO NOTHING`,
      );
      await manager.query(
        `INSERT INTO "rbac_permissions" ("id", "name") VALUES ($1, 'users'), ($2, 'rbac')`,
        [USERS_PERMISSION, RBAC_PERMISSION],
      );
      for (const action of USER_ACTIONS) {
        await manager.query(
          `INSERT INTO "rbac_permission_actions" ("permission_id", "action") VALUES ($1, $2)`,
          [USERS_PERMISSION, action],
        );
      }
      await manager.query(
        `INSERT INTO "rbac_permission_actions" ("permission_id", "action") VALUES ($1, 'manage')`,
        [RBAC_PERMISSION],
      );
      await manager.query(
        `INSERT INTO "rbac_roles" ("id", "name") VALUES ($1, 'user'), ($2, 'admin')`,
        [USER_ROLE, ADMIN_ROLE],
      );
      const userGrant = await manager.query<{ id: string }[]>(
        `INSERT INTO "rbac_grants" ("role_id", "permission_id", "all_actions")
         VALUES ($1, $2, false) RETURNING "id"`,
        [USER_ROLE, USERS_PERMISSION],
      );
      for (const action of ['read', 'update', 'delete']) {
        await manager.query(
          `INSERT INTO "rbac_grant_actions" ("grant_id", "action") VALUES ($1, $2)`,
          [userGrant[0].id, action],
        );
      }
      await manager.query(
        `INSERT INTO "rbac_grants" ("role_id", "permission_id", "all_actions")
         VALUES ($1, $2, true), ($1, $3, true)`,
        [ADMIN_ROLE, USERS_PERMISSION, RBAC_PERMISSION],
      );
      await manager.query(
        `INSERT INTO "user_roles" ("user_id", "role_id")
         SELECT u."id", $1
         FROM "users" u
         WHERE NOT EXISTS (
           SELECT 1 FROM "user_roles" existing WHERE existing."user_id" = u."id"
         )`,
        [USER_ROLE],
      );
      if (adminUserId) {
        await manager.query(
          `INSERT INTO "user_roles" ("user_id", "role_id") VALUES ($1, $2)
           ON CONFLICT ("user_id", "role_id") DO NOTHING`,
          [adminUserId, ADMIN_ROLE],
        );
      }
    });
  }
}
