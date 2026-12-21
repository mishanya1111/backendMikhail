import { Inject, Injectable } from '@nestjs/common';
import {
  HealthCheckService,
  HealthCheckResult,
  HealthIndicatorService,
} from '@nestjs/terminus';

import { authSecretsProblem } from '@/core/config/auth-secrets';
import { ConfigService } from '@/core/config/config.service';
import { PHOTO_STORAGE } from '@/core/photos/photo-storage';
import type { PhotoStorage } from '@/core/photos/photo-storage';
import { RbacSnapshotService } from '@/modules/authorization/rbac-snapshot.service';
import { RouteDeclarationService } from '@/modules/authorization/route-declaration.service';

@Injectable()
export class HealthService {
  constructor(
    private readonly healthCheckService: HealthCheckService,
    private readonly healthIndicatorService: HealthIndicatorService,
    private readonly configService: ConfigService,
    private readonly routes: RouteDeclarationService,
    private readonly rbac: RbacSnapshotService,
    @Inject(PHOTO_STORAGE)
    private readonly photos: PhotoStorage,
  ) {}

  getEmptyResponse(): HealthCheckResult {
    return {
      status: 'ok',
      details: {},
    };
  }

  checkHealth() {
    return this.healthCheckService.check([
      () => this.checkAuthSecrets(),
      () => this.checkRoutes(),
      () => this.checkRbac(),
      () => this.checkPhotos(),
    ]);
  }

  private checkAuthSecrets() {
    const indicator = this.healthIndicatorService.check('auth_secrets');
    const problem = authSecretsProblem({
      JWT_ACCESS_SECRET: this.configService.get('JWT_ACCESS_SECRET'),
      JWT_REFRESH_SECRET: this.configService.get('JWT_REFRESH_SECRET'),
      LOGIN_CHALLENGE_HMAC_KEY: this.configService.get(
        'LOGIN_CHALLENGE_HMAC_KEY',
      ),
      LOGIN_AUDIT_HMAC_KEY: this.configService.get('LOGIN_AUDIT_HMAC_KEY'),
      JWT_ISSUER: this.configService.get('JWT_ISSUER'),
      JWT_AUDIENCE: this.configService.get('JWT_AUDIENCE'),
    });

    if (problem) {
      return indicator.down('invalid auth configuration');
    }

    return indicator.up();
  }

  private checkRoutes() {
    const indicator = this.healthIndicatorService.check('route_declarations');
    if (!this.routes.isValid()) {
      return indicator.down('invalid route declarations');
    }
    return indicator.up();
  }

  private checkRbac() {
    const indicator = this.healthIndicatorService.check('rbac_snapshot');
    if (!this.rbac.isReady()) {
      return indicator.down('rbac snapshot unavailable');
    }
    return indicator.up();
  }

  private async checkPhotos() {
    const indicator = this.healthIndicatorService.check('photo_storage');
    if (!(await this.photos.ping())) {
      return indicator.down('photo storage unavailable');
    }
    return indicator.up();
  }
}
