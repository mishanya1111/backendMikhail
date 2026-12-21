import { Module } from '@nestjs/common';

import { ConfigService } from '@/core/config/config.service';

import { LocalPhotoStorage } from './local-photo-storage';
import { PHOTO_STORAGE, PhotoStorage } from './photo-storage';
import { S3PhotoStorage } from './s3-photo-storage';

@Module({
  providers: [
    {
      provide: PHOTO_STORAGE,
      inject: [ConfigService],
      useFactory: (config: ConfigService): PhotoStorage => {
        const storage =
          config.get('PHOTO_STORAGE') ??
          (config.get('NODE_ENV') === 'production' ? 's3' : 'local');

        if (storage === 's3') {
          return new S3PhotoStorage({
            endpoint: config.get('S3_ENDPOINT') || undefined,
            region: config.get('S3_REGION') ?? '',
            bucket: config.get('S3_BUCKET') ?? '',
            accessKeyId: config.get('S3_ACCESS_KEY_ID') ?? '',
            secretAccessKey: config.get('S3_SECRET_ACCESS_KEY') ?? '',
            forcePathStyle: config.get('S3_FORCE_PATH_STYLE') !== false,
          });
        }

        return new LocalPhotoStorage(
          config.get('PHOTO_LOCAL_DIR') ?? 'var/photos',
        );
      },
    },
  ],
  exports: [PHOTO_STORAGE],
})
export class PhotoStorageModule {}
