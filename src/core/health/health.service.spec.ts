import { Test, TestingModule } from '@nestjs/testing';
import { HealthCheckService, HealthIndicatorService } from '@nestjs/terminus';

import { ConfigService } from '@/core/config/config.service';
import { PHOTO_STORAGE } from '@/core/photos/photo-storage';
import { RbacSnapshotService } from '@/modules/authorization/rbac-snapshot.service';
import { RouteDeclarationService } from '@/modules/authorization/route-declaration.service';

import { HealthService } from './health.service';

const ACCESS = 'a'.repeat(32);
const REFRESH = 'b'.repeat(32);
const CHALLENGE = 'c'.repeat(32);
const AUDIT = 'd'.repeat(32);

describe('HealthService', () => {
  let service: HealthService;
  let config: Record<string, string>;

  beforeEach(async () => {
    config = {
      JWT_ACCESS_SECRET: ACCESS,
      JWT_REFRESH_SECRET: REFRESH,
      LOGIN_CHALLENGE_HMAC_KEY: CHALLENGE,
      LOGIN_AUDIT_HMAC_KEY: AUDIT,
      JWT_ISSUER: 'mnt-api',
      JWT_AUDIENCE: 'mnt-clients',
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        HealthService,
        {
          provide: HealthCheckService,
          useValue: {
            check: (indicators: Array<() => unknown>) =>
              Promise.all(indicators.map((indicator) => indicator())),
          },
        },
        {
          provide: HealthIndicatorService,
          useValue: {
            check: (key: string) => ({
              up: () => ({ [key]: { status: 'up' } }),
              down: (message?: string) => ({
                [key]: { status: 'down', message },
              }),
            }),
          },
        },
        {
          provide: ConfigService,
          useValue: {
            get: (key: string) => config[key],
          },
        },
        {
          provide: RouteDeclarationService,
          useValue: { isValid: () => true },
        },
        {
          provide: RbacSnapshotService,
          useValue: { isReady: () => true },
        },
        {
          provide: PHOTO_STORAGE,
          useValue: { ping: () => Promise.resolve(true) },
        },
      ],
    }).compile();

    service = module.get(HealthService);
  });

  it('reports auth secrets as up when they are distinct and long enough', async () => {
    const [result] = (await service.checkHealth()) as unknown as Array<
      Record<string, unknown>
    >;
    expect(result).toEqual({ auth_secrets: { status: 'up' } });
  });

  it('reports auth secrets as down without echoing secret values', async () => {
    config.JWT_ACCESS_SECRET = 'short';
    const [result] = (await service.checkHealth()) as unknown as Array<
      Record<string, unknown>
    >;
    expect(result).toEqual({
      auth_secrets: { status: 'down', message: 'invalid auth configuration' },
    });
    expect(JSON.stringify(result)).not.toContain('short');
  });
});
