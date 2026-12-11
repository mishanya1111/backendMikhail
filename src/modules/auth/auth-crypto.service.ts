import { Injectable, OnModuleInit } from '@nestjs/common';
import * as argon2 from 'argon2';
import {
  createHmac,
  randomBytes,
  randomInt,
  timingSafeEqual,
} from 'node:crypto';

import { ConfigService } from '../../core/config/config.service';

@Injectable()
export class AuthCryptoService implements OnModuleInit {
  private readonly hmacSecret: string;
  private readonly loginChallengeKey: string;
  private readonly auditKey: string;
  private dummyPasswordHash: string | null = null;

  constructor(private readonly configService: ConfigService) {
    this.hmacSecret = this.configService.get('AUTH_MAGIC_LINK_HMAC_SECRET');
    this.loginChallengeKey = this.configService.get('LOGIN_CHALLENGE_HMAC_KEY');
    this.auditKey = this.configService.get('LOGIN_AUDIT_HMAC_KEY');
  }

  async onModuleInit(): Promise<void> {
    this.dummyPasswordHash = await argon2.hash(
      randomBytes(32).toString('hex'),
      {
        type: argon2.argon2id,
      },
    );
  }

  /**
   * Медленное хеширование пароля через Argon2id.
   * Соль генерируется автоматически и включается в итоговую строку хеша.
   */
  async hashPassword(password: string): Promise<string> {
    return argon2.hash(password, {
      type: argon2.argon2id,
    });
  }

  async verifyPassword(password: string, storedHash: string): Promise<boolean> {
    try {
      return await argon2.verify(storedHash, password);
    } catch {
      return false;
    }
  }

  async verifyDummyPassword(password: string): Promise<boolean> {
    if (!this.dummyPasswordHash) {
      throw new Error('Dummy password hash is not ready');
    }
    return this.verifyPassword(password, this.dummyPasswordHash);
  }

  generateOtpCode(): string {
    const num = randomInt(0, 1_000_000);
    return num.toString().padStart(6, '0');
  }

  generateMagicLinkToken(): string {
    return randomBytes(32).toString('hex');
  }

  generateLoginMagicSecret(): string {
    return randomBytes(32).toString('base64url');
  }

  /**
   * Вычисление HMAC-SHA256 для секрета (кода или токена ссылки).
   * Позволяет искать запись по хешу в БД и не позволяет восстановить секрет.
   */
  computeSecretHmac(secret: string): string {
    return createHmac('sha256', this.hmacSecret).update(secret).digest('hex');
  }

  /** HMAC секрета входа отдельным ключом, не ключом регистрации. */
  computeLoginChallengeHmac(secret: string): string {
    return createHmac('sha256', this.loginChallengeKey)
      .update(secret)
      .digest('hex');
  }

  auditSubjectRef(normalizedEmail: string): string {
    return createHmac('sha256', this.auditKey)
      .update(normalizedEmail)
      .digest('hex');
  }

  safeCompareHex(a: string, b: string): boolean {
    const bufA = Buffer.from(a, 'hex');
    const bufB = Buffer.from(b, 'hex');
    if (bufA.length !== bufB.length || bufA.length === 0) {
      return false;
    }
    return timingSafeEqual(bufA, bufB);
  }
}
