import {
  clearAuthCookies,
  cookieSameSite,
  isCrossSite,
  setAuthCookies,
} from './auth-cookies';
import { ACCESS_TTL_SECONDS, REFRESH_TTL_SECONDS } from './auth.constants';

describe('auth cookies', () => {
  it('treats different ports on localhost as the same site', () => {
    const req = {
      protocol: 'http',
      hostname: 'localhost',
      headers: { origin: 'http://localhost:5174' },
    };
    expect(isCrossSite(req)).toBe(false);
    expect(cookieSameSite(req)).toBe('strict');
  });

  it('treats another registrable domain as cross-site', () => {
    const req = {
      protocol: 'https',
      hostname: 'api.example.com',
      headers: { origin: 'https://app.other.com' },
    };
    expect(isCrossSite(req)).toBe(true);
    expect(cookieSameSite(req)).toBe('none');
  });

  it('treats a scheme change as cross-site', () => {
    const req = {
      protocol: 'http',
      hostname: 'example.com',
      headers: { origin: 'https://example.com' },
    };
    expect(isCrossSite(req)).toBe(true);
  });

  it('sets host-only secure cookies and clears them with the same path', () => {
    const setCookie = jest.fn();
    const clearCookie = jest.fn();
    const reply = { setCookie, clearCookie };

    setAuthCookies(
      reply,
      { accessToken: 'access', refreshToken: 'refresh' },
      'strict',
    );
    clearAuthCookies(reply, 'none');

    expect(setCookie).toHaveBeenNthCalledWith(1, 'access_token', 'access', {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/',
      maxAge: ACCESS_TTL_SECONDS,
    });
    expect(setCookie).toHaveBeenNthCalledWith(2, 'refresh_token', 'refresh', {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/auth/refresh',
      maxAge: REFRESH_TTL_SECONDS,
    });
    expect(clearCookie).toHaveBeenCalledWith('access_token', {
      httpOnly: true,
      secure: true,
      sameSite: 'none',
      path: '/',
    });
    expect(clearCookie).toHaveBeenCalledWith('refresh_token', {
      httpOnly: true,
      secure: true,
      sameSite: 'none',
      path: '/auth/refresh',
    });
    expect(JSON.stringify(setCookie.mock.calls)).not.toContain('domain');
  });
});
