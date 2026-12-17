import { Injectable } from '@nestjs/common';

import { AuthCryptoService } from './auth-crypto.service';
import { LOGIN_FAILURE_LIMIT, LOGIN_FAILURE_WINDOW_MS } from './auth.constants';

@Injectable()
export class LoginFailureLimitService {
  private readonly failures = new Map<string, number[]>();

  constructor(private readonly cryptoService: AuthCryptoService) {}

  check(
    email: string,
    ip: string,
  ): { blocked: boolean; retryAfterSeconds: number } {
    const stamps = this.prune(email, ip);
    if (stamps.length >= LOGIN_FAILURE_LIMIT) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((stamps[0] + LOGIN_FAILURE_WINDOW_MS - Date.now()) / 1000),
      );
      return { blocked: true, retryAfterSeconds };
    }
    return { blocked: false, retryAfterSeconds: 0 };
  }

  record(email: string, ip: string): void {
    const stamps = this.prune(email, ip);
    stamps.push(Date.now());
    this.failures.set(this.key(email, ip), stamps);
  }

  clear(): void {
    this.failures.clear();
  }

  private prune(email: string, ip: string): number[] {
    const now = Date.now();
    const stamps = (this.failures.get(this.key(email, ip)) ?? []).filter(
      (stamp) => now - stamp < LOGIN_FAILURE_WINDOW_MS,
    );
    this.failures.set(this.key(email, ip), stamps);
    return stamps;
  }

  /** Ключ лимита: HMAC email и IP, чтобы адрес не лежал в памяти открытым текстом. */
  private key(email: string, ip: string): string {
    return `${this.cryptoService.auditSubjectRef(email)}|${ip}`;
  }
}
