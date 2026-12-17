import { Injectable } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { DataSource } from 'typeorm';

import { ConfigService } from '../../core/config/config.service';

@Injectable()
export class RbacAssignmentService {
  constructor(
    @InjectDataSource()
    private readonly dataSource: DataSource,
  ) {}

  async assignRoleByName(userId: string, roleName: string): Promise<void> {
    await this.dataSource.transaction(async (manager) => {
      const roles = await manager.query<{ id: string }[]>(
        `SELECT "id" FROM "rbac_roles" WHERE "name" = $1`,
        [roleName],
      );
      if (roles.length === 0) {
        throw new Error(`Role ${roleName} is not configured`);
      }

      await manager.query(
        `INSERT INTO "rbac_assignments" ("user_id", "role_id") VALUES ($1, $2)
         ON CONFLICT ("user_id", "role_id") DO NOTHING`,
        [userId, roles[0].id],
      );
      await manager.query(
        `UPDATE "rbac_policy" SET "version" = "version" + 1 WHERE "id" = 1`,
      );
    });
  }
}

@Injectable()
export class DeletionReceiptService {
  constructor(
    @InjectDataSource()
    private readonly dataSource: DataSource,
    private readonly configService: ConfigService,
  ) {}

  async matches(userId: string, secret: string): Promise<boolean> {
    const rows = await this.dataSource.query<{ secret_hash: string }[]>(
      `SELECT "secret_hash" FROM "user_deletion_receipts" WHERE "user_id" = $1`,
      [userId],
    );
    if (rows.length === 0) {
      return false;
    }
    const actual = createHmac(
      'sha256',
      this.configService.get('LOGIN_CHALLENGE_HMAC_KEY'),
    )
      .update(secret)
      .digest('hex');
    return safeEqual(rows[0].secret_hash, actual);
  }
}

function safeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, 'hex');
  const b = Buffer.from(right, 'hex');
  if (a.length !== b.length || a.length === 0) {
    return false;
  }
  return timingSafeEqual(a, b);
}
