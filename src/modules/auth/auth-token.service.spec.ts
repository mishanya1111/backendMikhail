import { ConfigService } from '../../core/config/config.service';
import { AuthTokenService } from './auth-token.service';
import { signHs256 } from '../../core/jwt/jwt-hs256';

const ACCESS = 'a'.repeat(32);
const REFRESH = 'b'.repeat(32);

function service(): AuthTokenService {
  const values: Record<string, string> = {
    JWT_ACCESS_SECRET: ACCESS,
    JWT_REFRESH_SECRET: REFRESH,
    JWT_ISSUER: 'mnt-api',
    JWT_AUDIENCE: 'mnt-clients',
  };
  return new AuthTokenService({
    get: (key: string) => values[key],
  } as ConfigService);
}

describe('AuthTokenService', () => {
  it('signs an access token that verifies only as access', () => {
    const tokens = service();
    const pair = tokens.signPair('user-1');

    expect(tokens.verify(pair.accessToken, 'access')).toEqual({
      userId: 'user-1',
    });
    expect(tokens.verify(pair.accessToken, 'refresh')).toEqual({
      error: 'signature',
    });
    expect(tokens.verify(pair.refreshToken, 'access')).toEqual({
      error: 'signature',
    });
    expect(tokens.verify(pair.refreshToken, 'refresh')).toEqual({
      userId: 'user-1',
    });
    expect(pair.accessToken.split('.')).toHaveLength(3);
    expect(
      JSON.parse(
        Buffer.from(pair.accessToken.split('.')[1], 'base64url').toString(),
      ),
    ).toEqual(
      expect.objectContaining({
        sub: 'user-1',
        iss: 'mnt-api',
        aud: 'mnt-clients',
        token_use: 'access',
      }),
    );
    const payload = JSON.parse(
      Buffer.from(pair.accessToken.split('.')[1], 'base64url').toString(),
    ) as { exp: number; iat: number };
    expect(payload.exp - payload.iat).toBe(15 * 60);
  });

  it('rejects a tampered signature, an expired token and a bad shape', () => {
    const tokens = service();
    const pair = tokens.signPair('user-1');
    const [header, body, signature] = pair.accessToken.split('.');
    const tampered = `${header}.${body}.${signature.slice(0, -2)}aa`;
    const now = Math.floor(Date.now() / 1000);
    const expired = signHs256(
      {
        token_use: 'access',
        iss: 'mnt-api',
        aud: 'mnt-clients',
        sub: 'user-1',
        iat: now - 120,
        exp: now - 60,
      },
      ACCESS,
    );

    expect(tokens.verify(tampered, 'access')).toEqual({
      error: 'signature',
    });
    expect(tokens.verify('not-a-jwt', 'access')).toEqual({
      error: 'malformed',
    });
    expect(tokens.verify(expired, 'access')).toEqual({
      error: 'expired',
    });
  });

  it('rejects an empty subject and the wrong audience', () => {
    const tokens = service();
    const now = Math.floor(Date.now() / 1000);
    const emptySubject = signHs256(
      {
        token_use: 'access',
        iss: 'mnt-api',
        aud: 'mnt-clients',
        sub: '',
        iat: now,
        exp: now + 900,
      },
      ACCESS,
    );
    const wrongAudience = signHs256(
      {
        token_use: 'access',
        iss: 'mnt-api',
        aud: 'someone-else',
        sub: 'user-1',
        iat: now,
        exp: now + 900,
      },
      ACCESS,
    );

    expect(tokens.verify(emptySubject, 'access')).toEqual({
      error: 'claims',
    });
    expect(tokens.verify(wrongAudience, 'access')).toEqual({
      error: 'claims',
    });
  });
});
