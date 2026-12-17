import { createHmac, timingSafeEqual } from 'node:crypto';

export type Hs256Failure = 'malformed' | 'signature';

function encode(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

function decodeJson(value: string): unknown {
  return JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
}

export function signHs256(
  payload: Record<string, unknown>,
  secret: string,
): string {
  const encodedHeader = encode({ alg: 'HS256', typ: 'JWT' });
  const encodedPayload = encode(payload);
  const data = `${encodedHeader}.${encodedPayload}`;
  const signature = createHmac('sha256', secret)
    .update(data)
    .digest('base64url');
  return `${data}.${signature}`;
}

export function verifyHs256(
  token: string,
  secret: string,
): { payload: Record<string, unknown> } | { error: Hs256Failure } {
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((part) => part.length === 0)) {
    return { error: 'malformed' };
  }

  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  let header: { alg?: unknown };
  let payload: unknown;
  try {
    header = decodeJson(encodedHeader) as { alg?: unknown };
    payload = decodeJson(encodedPayload);
  } catch {
    return { error: 'malformed' };
  }

  if (
    !header ||
    typeof header !== 'object' ||
    header.alg !== 'HS256' ||
    !payload ||
    typeof payload !== 'object' ||
    Array.isArray(payload)
  ) {
    return { error: 'malformed' };
  }

  const expected = createHmac('sha256', secret)
    .update(`${encodedHeader}.${encodedPayload}`)
    .digest();
  const actual = Buffer.from(encodedSignature, 'base64url');
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    return { error: 'signature' };
  }

  return { payload: payload as Record<string, unknown> };
}
