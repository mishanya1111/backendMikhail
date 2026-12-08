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
