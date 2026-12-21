import { Readable } from 'node:stream';

export const PHOTO_STORAGE = 'PHOTO_STORAGE';

export type PhotoReadResult =
  | { status: 'found'; stream: Readable }
  | { status: 'not_found' }
  | { status: 'unavailable' };

export type PhotoDeleteResult =
  | { status: 'found' }
  | { status: 'not_found' }
  | { status: 'unavailable' };

export interface PhotoStorage {
  read(key: string): Promise<PhotoReadResult>;
  delete(key: string): Promise<PhotoDeleteResult>;
  ping(): Promise<boolean>;
}

const PHOTO_KEY = /^[A-Za-z0-9._-]{1,128}$/;

export function isSafePhotoKey(key: string): boolean {
  return PHOTO_KEY.test(key) && key !== '.' && key !== '..';
}
