import { Injectable } from '@nestjs/common';
import { InjectDataSource, InjectRepository } from '@nestjs/typeorm';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { DataSource, Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { ConfigService } from '../../core/config/config.service';
import { RbacPolicyState, RbacRole, UserRole } from './entities/rbac.entity';

@Injectable()
export class RbacAssignmentService {
  constructor(
    @InjectRepository(RbacRole)
    private readonly roles: Repository<RbacRole>,
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
    @InjectRepository(RbacPolicyState)
    private readonly policy: Repository<RbacPolicyState>,
  ) {}

  /**
   * Назначает роль user, если её ещё нет, и поднимает версию в текущей транзакции.
   */
  @Transactional()
  async assignDefaultUserRole(userId: string): Promise<void> {
    const role = await this.roles.findOne({ where: { name: 'user' } });
    if (!role) {
      return;
    }
    const existing = await this.userRoles.findOne({
      where: { userId, roleId: role.id },
    });
    if (existing) {
      return;
    }
    await this.userRoles.insert({ userId, roleId: role.id });
    await this.policy.increment({ id: 1 }, 'version', 1);
  }
}

@Injectable()
export class DeletionReceiptService {
  constructor(
    @InjectDataSource()
    private readonly dataSource: DataSource,
    private readonly configService: ConfigService,
  ) {}

  /** Сверяет секрет квитанции с HMAC, сохранённым для этого пользователя. */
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
