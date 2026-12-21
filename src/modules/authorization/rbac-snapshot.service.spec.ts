import { DataSource } from 'typeorm';

import { AuthAuditService } from '../auth/auth-audit.service';
import { RbacSnapshotService } from './rbac-snapshot.service';

describe('RbacSnapshotService', () => {
  const audit = { log: jest.fn() };

  function service(rows: {
    version: number | null;
    pairs: { permission: string; action: string }[];
    grants: { user_id: string; permission: string; action: string }[];
    failLoad?: boolean;
  }): RbacSnapshotService {
    let version = rows.version;
    const dataSource = {
      query: jest.fn((sql: string) => {
        if (sql.includes('rbac_policy')) {
          return Promise.resolve(version === null ? [] : [{ version }]);
        }
        return Promise.resolve([]);
      }),
      transaction: jest.fn((work: (manager: unknown) => Promise<unknown>) => {
        if (rows.failLoad) {
          return Promise.reject(new Error('snapshot down'));
        }
        const manager = {
          query: jest.fn((sql: string) => {
            if (sql.includes('user_roles')) {
              return Promise.resolve(rows.grants);
            }
            return Promise.resolve(rows.pairs);
          }),
        };
        return work(manager);
      }),
    };

    const instance = new RbacSnapshotService(
      dataSource as unknown as DataSource,
      audit as unknown as AuthAuditService,
      { ensureInitialPolicy: jest.fn(() => Promise.resolve()) } as never,
    );

    return Object.assign(instance, {
      bump() {
        version = version === null ? 1 : version + 1;
      },
    });
  }

  beforeEach(() => {
    audit.log.mockClear();
  });

  it('allows a granted pair and denies an unknown one', async () => {
    const rbac = service({
      version: 1,
      pairs: [{ permission: 'users', action: 'delete' }],
      grants: [{ user_id: 'user-1', permission: 'users', action: 'delete' }],
    });

    await expect(
      rbac.authorize(
        'user-1',
        'users',
        'delete',
        'req',
        'UsersController.remove',
      ),
    ).resolves.toBe('allow');
    await expect(
      rbac.authorize(
        'user-1',
        'rbac',
        'manage',
        'req',
        'RbacController.manage',
      ),
    ).resolves.toBe('deny');
  });

  it('reloads when the policy version changes and drops the old snapshot if loading fails', async () => {
    const rbac = service({
      version: 1,
      pairs: [{ permission: 'users', action: 'read' }],
      grants: [{ user_id: 'user-1', permission: 'users', action: 'read' }],
    });

    await expect(
      rbac.authorize('user-1', 'users', 'read', 'req', 'probe'),
    ).resolves.toBe('allow');

    (rbac as unknown as { bump: () => void }).bump();
    (
      rbac as unknown as { dataSource: { transaction: jest.Mock } }
    ).dataSource.transaction.mockImplementation(() => {
      throw new Error('snapshot down');
    });

    await expect(
      rbac.authorize('user-1', 'users', 'read', 'req', 'probe'),
    ).resolves.toBe('unavailable');
    expect(rbac.isReady()).toBe(false);
  });
});
