import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpStatus,
  Injectable,
} from '@nestjs/common';
import { ThrottlerException } from '@nestjs/throttler';
import { FastifyReply, FastifyRequest } from 'fastify';

import { AuthAuditService } from './auth-audit.service';

@Catch(ThrottlerException)
@Injectable()
export class AuthRateLimitFilter implements ExceptionFilter {
  constructor(private readonly audit: AuthAuditService) {}

  catch(_exception: ThrottlerException, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const req = http.getRequest<FastifyRequest>();
    const reply = http.getResponse<FastifyReply>();
    const path = req.url ?? '';

    this.audit.log({
      event: path.includes('/auth/refresh')
        ? 'refresh_rate_limit'
        : 'login_rate_limit',
      result: 'rejected',
      requestId: String(req.id),
      limit: 'ip',
    });

    void reply.status(HttpStatus.TOO_MANY_REQUESTS).send({
      statusCode: 429,
      code: 'too_many_requests',
      message: 'Too many requests',
    });
  }
}
