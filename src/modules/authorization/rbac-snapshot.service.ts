import { Injectable } from '@nestjs/common';
import { InjectDataSource } from '@nestjs/typeorm';
import { DataSource } from 'typeorm';

import { AuthAuditService } from '../auth/auth-audit.service';
import { RbacBootstrapService } from './rbac-bootstrap.service';

export interface PolicySnapshot {
  version: number;
  grantsByUser: Map<string, Set<string>>;
  knownPairs: Set<string>;
}

interface GrantRow {
  user_id: string;
  permission: string;
  action: string;
}

interface PairRow {
  permission: string;
  action: string;
}

@Injectable()
export class RbacSnapshotService {
  private current: PolicySnapshot | null = null;

  constructor(
    @InjectDataSource()
    private readonly dataSource: DataSource,
    private readonly audit: AuthAuditService,
    private readonly bootstrap: RbacBootstrapService,
  ) {}

  async onModuleInit(): Promise<void> {
    try {
      await this.bootstrap.ensureInitialPolicy();
    } catch {
      this.current = null;
      this.audit.log({
        event: 'rbac_bootstrap',
        result: 'failed',
        category: 'rbac_snapshot',
      });
      return;
    }
    this.current = await this.reload(null);
  }

  isReady(): boolean {
    return this.current !== null;
  }

  async authorize(
    userId: string,
    permission: string,
    action: string,
    requestId: string,
    operation: string,
  ): Promise<'allow' | 'deny' | 'unavailable'> {
    const snapshot = await this.reload(this.current);
    if (!snapshot) {
      return 'unavailable';
    }

    const pair = `${permission}@${action}`;
    const allowed =
      snapshot.knownPairs.has(pair) &&
      (snapshot.grantsByUser.get(userId)?.has(pair) ?? false);

    this.audit.log({
      event: 'authorization',
      result: allowed ? 'allowed' : 'permission_denied',
      requestId,
      userId,
      operation,
      permission,
      action,
      policyVersion: String(snapshot.version),
      category: allowed ? undefined : 'permission_denied',
    });

    return allowed ? 'allow' : 'deny';
  }

  private async reload(
    previous: PolicySnapshot | null,
  ): Promise<PolicySnapshot | null> {
    let version: number | null;
    try {
      version = await this.readVersion();
    } catch {
      this.current = null;
      this.audit.log({
        event: 'authorization_unavailable',
        result: 'unavailable',
        category: 'rbac_version',
      });
      return null;
    }

    if (version === null) {
      this.current = null;
      return null;
    }

    if (previous && previous.version === version) {
      return previous;
    }

    try {
      const loaded = await this.loadSnapshot(version);
      this.current = loaded;
      this.audit.log({
        event: 'rbac_snapshot_reloaded',
        result: 'reloaded',
        policyVersion: String(loaded.version),
      });
      return loaded;
    } catch {
      this.current = null;
      this.audit.log({
        event: 'authorization_unavailable',
        result: 'unavailable',
        category: 'rbac_snapshot',
      });
      return null;
    }
  }

  private async readVersion(): Promise<number | null> {
    const rows = await this.dataSource.query<{ version: number }[]>(
      `SELECT "version" FROM "rbac_policy_state" WHERE "id" = 1`,
    );
    if (rows.length === 0) {
      return null;
    }
    return Number(rows[0].version);
  }

  private async loadSnapshot(version: number): Promise<PolicySnapshot> {
    return this.dataSource.transaction(async (manager) => {
      const pairs = await manager.query<PairRow[]>(
        `SELECT p."name" AS permission, a."action" AS action
         FROM "rbac_permission_actions" a
         JOIN "rbac_permissions" p ON p."id" = a."permission_id"`,
      );
      const grants = await manager.query<GrantRow[]>(
        `SELECT ur."user_id" AS user_id, p."name" AS permission, a."action" AS action
         FROM "user_roles" ur
         JOIN "rbac_grants" g ON g."role_id" = ur."role_id"
         JOIN "rbac_permissions" p ON p."id" = g."permission_id"
         JOIN "rbac_permission_actions" a ON a."permission_id" = p."id"
         WHERE g."all_actions" = true
            OR EXISTS (
              SELECT 1 FROM "rbac_grant_actions" ga
              WHERE ga."grant_id" = g."id" AND ga."action" = a."action"
            )`,
      );

      const knownPairs = new Set(
        pairs.map((row) => `${row.permission}@${row.action}`),
      );
      const grantsByUser = new Map<string, Set<string>>();
      for (const row of grants) {
        const pair = `${row.permission}@${row.action}`;
        const current = grantsByUser.get(row.user_id) ?? new Set<string>();
        current.add(pair);
        grantsByUser.set(row.user_id, current);
      }

      return { version, grantsByUser, knownPairs };
    });
  }
}
