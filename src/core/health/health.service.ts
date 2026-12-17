import { Injectable } from '@nestjs/common';
import {
  HealthCheckService,
  HealthCheckResult,
  HealthIndicatorService,
} from '@nestjs/terminus';

import { authSecretsProblem } from '@/core/config/auth-secrets';
import { ConfigService } from '@/core/config/config.service';

@Injectable()
export class HealthService {
  constructor(
    private readonly healthCheckService: HealthCheckService,
    private readonly healthIndicatorService: HealthIndicatorService,
    private readonly configService: ConfigService,
  ) {}

  getEmptyResponse(): HealthCheckResult {
    return {
      status: 'ok',
      details: {},
    };
  }

  checkHealth() {
    return this.healthCheckService.check([() => this.checkAuthSecrets()]);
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
}
