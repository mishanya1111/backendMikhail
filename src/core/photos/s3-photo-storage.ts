import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadBucketCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { Readable } from 'node:stream';

import {
  isSafePhotoKey,
  PhotoDeleteResult,
  PhotoReadResult,
  PhotoStorage,
} from './photo-storage';

export interface S3PhotoStorageOptions {
  endpoint?: string;
  region: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle: boolean;
}
//првоерить на S3 позже если будет задание
export class S3PhotoStorage implements PhotoStorage {
  private readonly client: S3Client;
  private readonly bucket: string;

  constructor(options: S3PhotoStorageOptions) {
    this.bucket = options.bucket;
    this.client = new S3Client({
      region: options.region,
      endpoint: options.endpoint || undefined,
      forcePathStyle: options.forcePathStyle,
      credentials: {
        accessKeyId: options.accessKeyId,
        secretAccessKey: options.secretAccessKey,
      },
    });
  }

  /** Читает объект из S3-совместимого хранилища потоком. */
  async read(key: string): Promise<PhotoReadResult> {
    if (!isSafePhotoKey(key)) {
      return { status: 'not_found' };
    }

    try {
      const result = await this.client.send(
        new GetObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      if (!result.Body) {
        return { status: 'not_found' };
      }
      return { status: 'found', stream: result.Body as Readable };
    } catch (error) {
      if (isMissingObject(error)) {
        return { status: 'not_found' };
      }
      return { status: 'unavailable' };
    }
  }

  /** Удаляет объект из S3-совместимого хранилища. */
  async delete(key: string): Promise<PhotoDeleteResult> {
    if (!isSafePhotoKey(key)) {
      return { status: 'not_found' };
    }

    try {
      await this.client.send(
        new DeleteObjectCommand({ Bucket: this.bucket, Key: key }),
      );
      return { status: 'found' };
    } catch (error) {
      if (isMissingObject(error)) {
        return { status: 'not_found' };
      }
      return { status: 'unavailable' };
    }
  }

  /** Проверяет доступность бакета без чтения пользовательских объектов. */
  async ping(): Promise<boolean> {
    try {
      await this.client.send(new HeadBucketCommand({ Bucket: this.bucket }));
      return true;
    } catch {
      return false;
    }
  }
}

function isMissingObject(error: unknown): boolean {
  if (!error || typeof error !== 'object') {
    return false;
  }
  const value = error as {
    name?: string;
    $metadata?: { httpStatusCode?: number };
  };
  return (
    value.name === 'NoSuchKey' ||
    value.name === 'NotFound' ||
    value.$metadata?.httpStatusCode === 404
  );
}
