export const ACCESS_TTL_SECONDS = 15 * 60;
export const REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60;
export const JWT_CLOCK_TOLERANCE_SECONDS = 30;

export const LOGIN_CHALLENGE_TTL_SECONDS = 600;
export const LOGIN_RESEND_COOLDOWN_SECONDS = 60;
export const LOGIN_MAX_OTP_ATTEMPTS = 5;

export const LOGIN_IP_LIMIT = 30;
export const LOGIN_IP_TTL_MS = 60_000;
export const LOGIN_FAILURE_LIMIT = 5;
export const LOGIN_FAILURE_WINDOW_MS = 15 * 60 * 1000;

export const ACCESS_COOKIE = 'access_token';
export const REFRESH_COOKIE = 'refresh_token';
export const ACCESS_COOKIE_PATH = '/';
export const REFRESH_COOKIE_PATH = '/auth/refresh';
