import Joi from 'joi';

import { authSecretsProblem } from './auth-secrets';
import { Config } from './config.types';

const secretSchema = Joi.string()
  .required()
  .custom((value: unknown, helpers) => {
    if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') < 32) {
      return helpers.error('string.min', { limit: 32 });
    }
    return value;
  }, 'minimum 32 bytes');

export const configValidationSchema = Joi.object<Config>({
  PORT: Joi.number().port().required(),
  NODE_ENV: Joi.string().valid('development', 'production', 'test').required(),

  /**
   * Cookie secret
   */
  COOKIE_SECRET: Joi.string().required(),

  /**
   * Health check options
   */
  HEALTH_CHECK_ENABLED: Joi.boolean().optional().default(false),

  /**
   * Throttler options
   */
  THROTTLE_GLOBAL_TTL: Joi.number().optional().default(10000),
  THROTTLE_GLOBAL_LIMIT: Joi.number().optional().default(10),
  THROTTLE_REGISTER_TTL: Joi.number()
    .integer()
    .min(1000)
    .optional()
    .default(60000),
  THROTTLE_REGISTER_LIMIT: Joi.number().integer().min(1).optional().default(5),

  /**
   * Auth & Registration options
   */
  AUTH_REGISTER_CONFIRMATION_ENABLED: Joi.boolean().optional().default(false),
  AUTH_REGISTER_CONFIRMATION_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .optional()
    .default('otp'),
  AUTH_MAGIC_LINK_HMAC_SECRET: Joi.string().min(16).required(),
  AUTH_CONFIRMATION_TTL_SECONDS: Joi.number()
    .integer()
    .min(60)
    .optional()
    .default(600),
  AUTH_RESEND_COOLDOWN_SECONDS: Joi.number()
    .integer()
    .min(10)
    .optional()
    .default(60),

  /**
   * Login, JWT and email challenge
   */
  JWT_ACCESS_SECRET: secretSchema,
  JWT_REFRESH_SECRET: secretSchema,
  LOGIN_CHALLENGE_HMAC_KEY: secretSchema,
  LOGIN_AUDIT_HMAC_KEY: secretSchema,
  JWT_ISSUER: Joi.string().min(1).required(),
  JWT_AUDIENCE: Joi.string().min(1).required(),
  LOGIN_EMAIL_CONFIRMATION_ENABLED: Joi.boolean().optional().default(false),
  LOGIN_EMAIL_CONFIRMATION_METHOD: Joi.string()
    .valid('otp', 'magic_link')
    .optional()
    .default('otp'),
  TRUSTED_FRONTEND_ORIGINS: Joi.string().allow('').optional().default(''),
  SMTP_HOST: Joi.string().min(1).required(),
  SMTP_PORT: Joi.number().port().required(),
  SMTP_FROM: Joi.string().min(3).required(),
  RBAC_BOOTSTRAP_ADMIN_USER_ID: Joi.string()
    .guid({ version: 'uuidv4' })
    .allow('')
    .optional()
    .default(''),

  PUBLIC_API_BASE_URL: Joi.string()
    .uri({ scheme: ['https'] })
    .required(),
  PHOTO_STORAGE: Joi.string().valid('local', 's3').optional(),
  PHOTO_LOCAL_DIR: Joi.string().min(1).optional().default('var/photos'),
  S3_ENDPOINT: Joi.string().uri().allow('').optional().default(''),
  S3_REGION: Joi.string().allow('').optional().default(''),
  S3_BUCKET: Joi.string().allow('').optional().default(''),
  S3_ACCESS_KEY_ID: Joi.string().allow('').optional().default(''),
  S3_SECRET_ACCESS_KEY: Joi.string().allow('').optional().default(''),
  S3_FORCE_PATH_STYLE: Joi.boolean().optional().default(true),

  /**
   * PostgreSQL database options
   */
  POSTGRES_HOST: Joi.string().hostname().required(),
  POSTGRES_PORT: Joi.number().port().required(),
  POSTGRES_USER: Joi.string().required(),
  POSTGRES_PASSWORD: Joi.string().required(),
  POSTGRES_DB: Joi.string().required(),
  POSTGRES_SYNCHRONIZE: Joi.boolean().optional().default(false),
  POSTGRES_LOGGING: Joi.boolean().optional().default(false),
  POSTGRES_MIGRATIONS_RUN: Joi.boolean().optional().default(false),
}).custom((value: Config, helpers) => {
  const problem = authSecretsProblem(value);
  if (problem) {
    return helpers.error('any.invalid', { message: problem });
  }

  const storageProblem = photoStorageProblem(value);
  if (storageProblem) {
    return helpers.error('any.invalid', { message: storageProblem });
  }

  return value;
});

function photoStorageProblem(value: Config): string | null {
  const storage =
    value.PHOTO_STORAGE ?? (value.NODE_ENV === 'production' ? 's3' : 'local');

  if (value.NODE_ENV === 'production' && storage !== 's3') {
    return 'Production photo storage must be S3-compatible';
  }

  if (storage === 's3') {
    if (
      !value.S3_REGION ||
      !value.S3_BUCKET ||
      !value.S3_ACCESS_KEY_ID ||
      !value.S3_SECRET_ACCESS_KEY
    ) {
      return 'S3 photo storage requires region, bucket and credentials';
    }
  }

  try {
    const url = new URL(value.PUBLIC_API_BASE_URL);
    if (url.pathname !== '/' && url.pathname !== '') {
      return 'PUBLIC_API_BASE_URL must be an HTTPS origin without a path';
    }
  } catch {
    return 'PUBLIC_API_BASE_URL must be an HTTPS origin without a path';
  }

  return null;
}
