import { createReadStream } from 'node:fs';
import { access, mkdir, unlink } from 'node:fs/promises';
import { constants } from 'node:fs';
import { join, resolve } from 'node:path';

import {
  isSafePhotoKey,
  PhotoDeleteResult,
  PhotoReadResult,
  PhotoStorage,
} from './photo-storage';

export class LocalPhotoStorage implements PhotoStorage {
  private readonly root: string;

  constructor(directory: string) {
    this.root = resolve(directory);
  }

  async read(key: string): Promise<PhotoReadResult> {
    const path = this.objectPath(key);
    if (!path) {
      return { status: 'not_found' };
    }

    try {
      await access(path, constants.R_OK);
      return { status: 'found', stream: createReadStream(path) };
    } catch (error) {
      if (isNotFound(error)) {
        return { status: 'not_found' };
      }
      return { status: 'unavailable' };
    }
  }

  async delete(key: string): Promise<PhotoDeleteResult> {
    const path = this.objectPath(key);
    if (!path) {
      return { status: 'not_found' };
    }

    try {
      await unlink(path);
      return { status: 'found' };
    } catch (error) {
      if (isNotFound(error)) {
        return { status: 'not_found' };
      }
      return { status: 'unavailable' };
    }
  }

  async ping(): Promise<boolean> {
    try {
      await mkdir(this.root, { recursive: true });
      await access(this.root, constants.R_OK | constants.W_OK);
      return true;
    } catch {
      return false;
    }
  }

  private objectPath(key: string): string | null {
    if (!isSafePhotoKey(key)) {
      return null;
    }
    const path = resolve(join(this.root, key));
    if (!path.startsWith(this.root)) {
      return null;
    }
    return path;
  }
}

function isNotFound(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error as { code?: string }).code === 'ENOENT'
  );
}
