import { authSecretsProblem } from './auth-secrets';
import { configValidationSchema } from './config.validation';
import { Config } from './config.types';

const ACCESS = 'a'.repeat(32);
const REFRESH = 'b'.repeat(32);
const CHALLENGE = 'c'.repeat(32);
const AUDIT = 'd'.repeat(32);

function validConfig(): Config {
  return {
    PORT: 3007,
    NODE_ENV: 'test',
    COOKIE_SECRET: 'cookie-secret',
    AUTH_MAGIC_LINK_HMAC_SECRET: 'registration-hmac-secret-value-32b',
    JWT_ACCESS_SECRET: ACCESS,
    JWT_REFRESH_SECRET: REFRESH,
    LOGIN_CHALLENGE_HMAC_KEY: CHALLENGE,
    LOGIN_AUDIT_HMAC_KEY: AUDIT,
    JWT_ISSUER: 'mnt-api',
    JWT_AUDIENCE: 'mnt-clients',
    SMTP_HOST: 'localhost',
    SMTP_PORT: 1025,
    SMTP_FROM: 'noreply@localhost',
    PUBLIC_API_BASE_URL: 'https://localhost:3007',
    POSTGRES_HOST: 'localhost',
    POSTGRES_PORT: 5432,
    POSTGRES_USER: 'postgres',
    POSTGRES_PASSWORD: 'postgres',
    POSTGRES_DB: 'app',
  };
}

describe('auth secrets', () => {
  it('accepts distinct secrets of at least 32 bytes', () => {
    expect(authSecretsProblem(validConfig())).toBeNull();
    const validated = configValidationSchema.validate(validConfig()) as {
      error?: unknown;
      value: Config;
    };
    expect(validated.error).toBeUndefined();
    expect(validated.value.LOGIN_EMAIL_CONFIRMATION_ENABLED).toBe(false);
    expect(validated.value.LOGIN_EMAIL_CONFIRMATION_METHOD).toBe('otp');
  });

  it('rejects a secret shorter than 32 bytes', () => {
    const config = { ...validConfig(), JWT_ACCESS_SECRET: 'short-secret' };
    expect(authSecretsProblem(config)).toMatch(/32 bytes/);
    const { error } = configValidationSchema.validate(config);
    expect(error).toBeDefined();
  });

  it('rejects a shared key for access, refresh, challenge or audit', () => {
    const config = { ...validConfig(), JWT_REFRESH_SECRET: ACCESS };
    expect(authSecretsProblem(config)).toMatch(/distinct/);
    const { error } = configValidationSchema.validate(config);
    expect(error).toBeDefined();
  });

  it('rejects missing issuer', () => {
    const rest: Partial<Config> = { ...validConfig() };
    delete rest.JWT_ISSUER;
    const { error } = configValidationSchema.validate(rest);
    expect(error).toBeDefined();
  });
});
