import Joi from 'joi';

import { Config } from './config.types';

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
});
