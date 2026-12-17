import { Injectable } from '@nestjs/common';

import { ConfigService } from '../../core/config/config.service';
import {
  ACCESS_TTL_SECONDS,
  JWT_CLOCK_TOLERANCE_SECONDS,
  REFRESH_TTL_SECONDS,
} from './auth.constants';
import { TokenSignFailedError } from './auth.errors';
import { signHs256, verifyHs256 } from '../../core/jwt/jwt-hs256';

export type TokenUse = 'access' | 'refresh';

export type JwtFailureCategory =
  | 'malformed'
  | 'signature'
  | 'expired'
  | 'claims'
  | 'token_use';

export interface IssuedTokens {
  accessToken: string;
  refreshToken: string;
}

@Injectable()
export class AuthTokenService {
  constructor(private readonly configService: ConfigService) {}

  /** Подписывает access на 15 минут и refresh на 30 дней. Оба создаются до ответа. */
  signPair(userId: string): IssuedTokens {
    if (!userId) {
      throw new TokenSignFailedError();
    }
    return {
      accessToken: this.sign(userId, 'access'),
      refreshToken: this.sign(userId, 'refresh'),
    };
  }

  verify(
    token: string,
    expectedUse: TokenUse,
  ): { userId: string } | { error: JwtFailureCategory } {
    const verified = verifyHs256(token, this.secret(expectedUse));
    if ('error' in verified) {
      return verified;
    }

    const payload = verified.payload;
    if (payload.token_use !== expectedUse) {
      return { error: 'token_use' };
    }
    if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
      return { error: 'claims' };
    }
    if (
      payload.iss !== this.configService.get('JWT_ISSUER') ||
      payload.aud !== this.configService.get('JWT_AUDIENCE')
    ) {
      return { error: 'claims' };
    }
    if (typeof payload.iat !== 'number' || typeof payload.exp !== 'number') {
      return { error: 'claims' };
    }

    const now = Math.floor(Date.now() / 1000);
    const tolerance = JWT_CLOCK_TOLERANCE_SECONDS;
    if (payload.exp <= now - tolerance) {
      return { error: 'expired' };
    }
    if (payload.iat > now + tolerance) {
      return { error: 'claims' };
    }

    const maxAge =
      expectedUse === 'access' ? ACCESS_TTL_SECONDS : REFRESH_TTL_SECONDS;
    if (now - payload.iat > maxAge + tolerance) {
      return { error: 'expired' };
    }

    return { userId: payload.sub };
  }

  private sign(userId: string, use: TokenUse): string {
    try {
      const iat = Math.floor(Date.now() / 1000);
      const ttl = use === 'access' ? ACCESS_TTL_SECONDS : REFRESH_TTL_SECONDS;
      return signHs256(
        {
          sub: userId,
          iss: this.configService.get('JWT_ISSUER'),
          aud: this.configService.get('JWT_AUDIENCE'),
          iat,
          exp: iat + ttl,
          token_use: use,
        },
        this.secret(use),
      );
    } catch {
      throw new TokenSignFailedError();
    }
  }

  private secret(use: TokenUse): string {
    return use === 'access'
      ? this.configService.get('JWT_ACCESS_SECRET')
      : this.configService.get('JWT_REFRESH_SECRET');
  }
}
