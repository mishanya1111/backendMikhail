export interface Config {
  PORT: number;
  NODE_ENV: 'development' | 'production' | 'test';

  /**
   * Cookie secret
   */
  COOKIE_SECRET: string;

  /**
   * Health check options
   */
  HEALTH_CHECK_ENABLED?: boolean;

  /**
   * Throttler options
   */
  THROTTLE_GLOBAL_TTL?: number;
  THROTTLE_GLOBAL_LIMIT?: number;
  THROTTLE_REGISTER_TTL?: number;
  THROTTLE_REGISTER_LIMIT?: number;

  /**
   * Auth & Registration options
   */
  AUTH_REGISTER_CONFIRMATION_ENABLED?: boolean;
  AUTH_REGISTER_CONFIRMATION_METHOD?: 'otp' | 'magic_link';
  AUTH_MAGIC_LINK_HMAC_SECRET: string;
  AUTH_CONFIRMATION_TTL_SECONDS?: number;
  AUTH_RESEND_COOLDOWN_SECONDS?: number;

  /**
   * Login, JWT and email challenge.
   * Access, refresh, challenge and audit keys must be distinct and at least 32 bytes.
   */
  JWT_ACCESS_SECRET: string;
  JWT_REFRESH_SECRET: string;
  LOGIN_CHALLENGE_HMAC_KEY: string;
  LOGIN_AUDIT_HMAC_KEY: string;
  JWT_ISSUER: string;
  JWT_AUDIENCE: string;
  LOGIN_EMAIL_CONFIRMATION_ENABLED?: boolean;
  LOGIN_EMAIL_CONFIRMATION_METHOD?: 'otp' | 'magic_link';
  TRUSTED_FRONTEND_ORIGINS?: string;
  SMTP_HOST: string;
  SMTP_PORT: number;
  SMTP_FROM: string;

  RBAC_BOOTSTRAP_ADMIN_USER_ID?: string;

  /**
   * Public HTTPS origin used to build protected photo URLs.
   */
  PUBLIC_API_BASE_URL: string;

  /**
   * Photo object storage. Local disk is allowed only outside production.
   */
  PHOTO_STORAGE?: 'local' | 's3';
  PHOTO_LOCAL_DIR?: string;
  S3_ENDPOINT?: string;
  S3_REGION?: string;
  S3_BUCKET?: string;
  S3_ACCESS_KEY_ID?: string;
  S3_SECRET_ACCESS_KEY?: string;
  S3_FORCE_PATH_STYLE?: boolean;

  /**
   * PostgreSQL database options
   */
  POSTGRES_HOST: string;
  POSTGRES_PORT: number;
  POSTGRES_USER: string;
  POSTGRES_PASSWORD: string;
  POSTGRES_DB: string;
  POSTGRES_SYNCHRONIZE?: boolean;
  POSTGRES_LOGGING?: boolean;
  POSTGRES_MIGRATIONS_RUN?: boolean;
}
