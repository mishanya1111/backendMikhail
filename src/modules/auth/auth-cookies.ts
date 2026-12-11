import {
  ACCESS_COOKIE,
  ACCESS_COOKIE_PATH,
  ACCESS_TTL_SECONDS,
  REFRESH_COOKIE,
  REFRESH_COOKIE_PATH,
  REFRESH_TTL_SECONDS,
} from './auth.constants';

export type CookieSameSite = 'strict' | 'none';

export interface AuthCookieReply {
  setCookie(
    name: string,
    value: string,
    options?: Record<string, unknown>,
  ): unknown;
  clearCookie(name: string, options?: Record<string, unknown>): unknown;
}

export interface IssuedTokens {
  accessToken: string;
  refreshToken: string;
}

export interface SiteRequest {
  protocol: string;
  hostname: string;
  headers: {
    origin?: string | string[];
    host?: string;
  };
}

function headerValue(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) {
    return value[0];
  }
  return value;
}

function registrableDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (
    host === 'localhost' ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    host.includes(':')
  ) {
    return host;
  }
  const parts = host.split('.').filter((part) => part.length > 0);
  if (parts.length <= 2) {
    return parts.join('.');
  }
  return parts.slice(-2).join('.');
}

export function isCrossSite(req: SiteRequest): boolean {
  const origin = headerValue(req.headers.origin);
  if (!origin) {
    return false;
  }
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return true;
  }
  const requestSite = `${req.protocol}://${registrableDomain(req.hostname)}`;
  const originSite = `${url.protocol.replace(':', '')}://${registrableDomain(url.hostname)}`;
  return requestSite !== originSite;
}

export function cookieSameSite(req: SiteRequest): CookieSameSite {
  return isCrossSite(req) ? 'none' : 'strict';
}

export function trustedOriginList(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);
}

function cookieOptions(
  sameSite: CookieSameSite,
  path: string,
  maxAge: number,
): Record<string, unknown> {
  return {
    httpOnly: true,
    secure: true,
    sameSite,
    path,
    maxAge,
  };
}

export function setAuthCookies(
  reply: AuthCookieReply,
  tokens: IssuedTokens,
  sameSite: CookieSameSite,
): void {
  reply.setCookie(
    ACCESS_COOKIE,
    tokens.accessToken,
    cookieOptions(sameSite, ACCESS_COOKIE_PATH, ACCESS_TTL_SECONDS),
  );
  reply.setCookie(
    REFRESH_COOKIE,
    tokens.refreshToken,
    cookieOptions(sameSite, REFRESH_COOKIE_PATH, REFRESH_TTL_SECONDS),
  );
}

export function clearAuthCookies(
  reply: AuthCookieReply,
  sameSite: CookieSameSite,
): void {
  reply.clearCookie(ACCESS_COOKIE, {
    httpOnly: true,
    secure: true,
    sameSite,
    path: ACCESS_COOKIE_PATH,
  });
  reply.clearCookie(REFRESH_COOKIE, {
    httpOnly: true,
    secure: true,
    sameSite,
    path: REFRESH_COOKIE_PATH,
  });
}

export function readCookie(
  cookies: Record<string, string | undefined> | undefined,
  name: string,
): string | undefined {
  const value = cookies?.[name];
  if (typeof value !== 'string' || value.length === 0) {
    return undefined;
  }
  return value;
}
