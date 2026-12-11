import { QueryFailedError } from 'typeorm';

import { TokenSignFailedError } from './auth.errors';

const CONNECTION_CODES = new Set([
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'ENOTFOUND',
  '57P01',
  '57P02',
  '57P03',
  '08000',
  '08001',
  '08003',
  '08004',
  '08006',
  '08007',
  '53300',
  '53400',
]);

function readCode(error: object): string | undefined {
  const value = error as { code?: unknown; driverError?: { code?: unknown } };
  if (typeof value.code === 'string') {
    return value.code;
  }
  if (typeof value.driverError?.code === 'string') {
    return value.driverError.code;
  }
  return undefined;
}

export function isPersistenceFailure(error: unknown): boolean {
  if (error instanceof TokenSignFailedError) {
    return false;
  }
  if (error instanceof QueryFailedError) {
    return true;
  }
  if (!error || typeof error !== 'object') {
    return false;
  }
  const code = readCode(error);
  if (code && CONNECTION_CODES.has(code)) {
    return true;
  }
  const name = (error as { name?: string }).name;
  return name === 'ConnectionNotFoundError' || name === 'ConnectionError';
}
