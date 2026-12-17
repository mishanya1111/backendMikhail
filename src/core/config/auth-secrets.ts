import { Config } from './config.types';

const MIN_SECRET_BYTES = 32;

export const AUTH_SECRET_KEYS = [
  'JWT_ACCESS_SECRET',
  'JWT_REFRESH_SECRET',
  'LOGIN_CHALLENGE_HMAC_KEY',
  'LOGIN_AUDIT_HMAC_KEY',
] as const;

export type AuthSecretKey = (typeof AUTH_SECRET_KEYS)[number];

export function secretByteLength(value: string | undefined): number {
  if (!value) {
    return 0;
  }
  return Buffer.byteLength(value, 'utf8');
}

export function authSecretsProblem(
  values: Partial<Pick<Config, AuthSecretKey | 'JWT_ISSUER' | 'JWT_AUDIENCE'>>,
): string | null {
  const secrets = AUTH_SECRET_KEYS.map((key) => values[key] ?? '');

  if (secrets.some((secret) => secretByteLength(secret) < MIN_SECRET_BYTES)) {
    return 'JWT and login HMAC keys must each be at least 32 bytes';
  }

  if (new Set(secrets).size !== secrets.length) {
    return 'JWT access, refresh, login challenge and audit keys must be distinct';
  }

  if (!values.JWT_ISSUER || !values.JWT_AUDIENCE) {
    return 'JWT_ISSUER and JWT_AUDIENCE are required';
  }

  return null;
}
