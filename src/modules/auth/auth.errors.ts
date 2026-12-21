import {
  BadRequestException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';

import { LoginChallengeMethod } from './entities/login-attempt.entity';

export class TokenSignFailedError extends Error {
  constructor() {
    super('Token signing failed');
    this.name = 'TokenSignFailedError';
  }
}

export function invalidCredentials(): UnauthorizedException {
  return new UnauthorizedException({
    statusCode: 401,
    code: 'invalid_credentials',
    message: 'Invalid credentials',
  });
}

export function invalidSession(): UnauthorizedException {
  return new UnauthorizedException({
    statusCode: 401,
    code: 'invalid_session',
    message: 'Invalid session',
  });
}

export function invalidChallenge(): BadRequestException {
  return new BadRequestException({
    statusCode: 400,
    message: 'Invalid or expired confirmation',
  });
}

export function csrfRejected(): ForbiddenException {
  return new ForbiddenException({
    statusCode: 403,
    code: 'csrf_rejected',
    message: 'CSRF check failed',
  });
}

export function permissionDenied(): ForbiddenException {
  return new ForbiddenException({
    statusCode: 403,
    code: 'permission_denied',
    message: 'Permission denied',
  });
}

export function ownershipDenied(): ForbiddenException {
  return new ForbiddenException({
    statusCode: 403,
    code: 'ownership_denied',
    message: 'Ownership denied',
  });
}

export function authorizationUnavailable(): ServiceUnavailableException {
  return new ServiceUnavailableException({
    statusCode: 503,
    code: 'authorization_unavailable',
    message: 'Authorization unavailable',
  });
}

export function tooManyRequests(retryAfterSeconds?: number): HttpException {
  return new HttpException(
    {
      statusCode: 429,
      code: 'too_many_requests',
      message: 'Too many requests',
      ...(retryAfterSeconds === undefined ? {} : { retryAfterSeconds }),
    },
    HttpStatus.TOO_MANY_REQUESTS,
  );
}

export function unavailable(): ServiceUnavailableException {
  return new ServiceUnavailableException({
    statusCode: 503,
    code: 'unavailable',
    message: 'Service unavailable',
  });
}

export function challengeDeliveryFailed(params: {
  method: LoginChallengeMethod;
  attemptId: string;
  retryAfterSeconds: number;
}): HttpException {
  return new HttpException(
    {
      statusCode: 503,
      confirmationRequired: true,
      method: params.method,
      attemptId: params.attemptId,
      retryAfterSeconds: params.retryAfterSeconds,
    },
    HttpStatus.SERVICE_UNAVAILABLE,
  );
}
