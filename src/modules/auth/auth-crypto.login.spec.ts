import { ConfigService } from '../../core/config/config.service';
import { AuthCryptoService } from './auth-crypto.service';

describe('AuthCryptoService login secrets', () => {
  const service = new AuthCryptoService({
    get: (key: string) => {
      const values: Record<string, string> = {
        AUTH_MAGIC_LINK_HMAC_SECRET: 'registration-hmac-secret-value',
        LOGIN_CHALLENGE_HMAC_KEY: 'c'.repeat(32),
        LOGIN_AUDIT_HMAC_KEY: 'd'.repeat(32),
      };
      return values[key];
    },
  } as ConfigService);

  it('compares login challenge HMACs in constant form and hides the email', () => {
    const otp = service.computeLoginChallengeHmac('123456');
    expect(
      service.safeCompareHex(otp, service.computeLoginChallengeHmac('123456')),
    ).toBe(true);
    expect(
      service.safeCompareHex(otp, service.computeLoginChallengeHmac('000000')),
    ).toBe(false);

    const subject = service.auditSubjectRef('user@example.com');
    expect(subject).toHaveLength(64);
    expect(subject).not.toContain('user@example.com');
    expect(subject).not.toBe(
      service.computeLoginChallengeHmac('user@example.com'),
    );
    expect(service.computeSecretHmac('123456')).not.toBe(otp);
  });

  it('creates a 32-byte magic-link secret', () => {
    const secret = service.generateLoginMagicSecret();
    expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(Buffer.from(secret, 'base64url')).toHaveLength(32);
  });
});
