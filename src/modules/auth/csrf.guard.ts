import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { FastifyRequest } from 'fastify';

import { ConfigService } from '../../core/config/config.service';
import { AuthAuditService } from './auth-audit.service';
import { trustedOriginList } from './auth-cookies';
import { csrfRejected } from './auth.errors';

@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(
    private readonly configService: ConfigService,
    private readonly audit: AuthAuditService,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<FastifyRequest>();
    const origin = readHeader(req.headers.origin);
    if (!origin) {
      return true;
    }

    const host = req.headers.host;
    const apiOrigin = `${req.protocol}://${host ?? ''}`;
    if (origin === apiOrigin) {
      return true;
    }

    const trusted = trustedOriginList(
      this.configService.get('TRUSTED_FRONTEND_ORIGINS'),
    );
    const csrf = readHeader(req.headers['x-csrf-protection']);
    if (!trusted.includes(origin) || csrf !== '1') {
      this.audit.log({
        event: 'csrf_rejected',
        result: 'rejected',
        requestId: String(req.id),
        category: 'csrf_rejected',
      });
      throw csrfRejected();
    }

    return true;
  }
}

function readHeader(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}
