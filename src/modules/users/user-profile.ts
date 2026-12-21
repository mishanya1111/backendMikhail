import { UserStatus } from './entities/user.entity';

export interface SafeProfileSource {
  id: string;
  email: string;
  displayName: string | null;
  photoKey: string | null;
  status: UserStatus;
  createdAt: Date;
  updatedAt: Date;
}

export interface SafeProfile {
  id: string;
  email: string;
  displayName: string | null;
  photoUrl: string | null;
  status: UserStatus;
  createdAt: string;
  updatedAt: string;
}

export function buildPhotoUrl(
  baseUrl: string,
  userId: string,
  photoKey: string | null,
  status: UserStatus,
): string | null {
  if (
    !photoKey ||
    status === UserStatus.DELETING ||
    status === UserStatus.DELETED
  ) {
    return null;
  }
  return `${baseUrl.replace(/\/$/, '')}/users/${userId}/photo`;
}

export function toSafeProfile(
  row: SafeProfileSource,
  baseUrl: string,
): SafeProfile {
  return {
    id: row.id,
    email: row.email,
    displayName: row.displayName,
    photoUrl: buildPhotoUrl(baseUrl, row.id, row.photoKey, row.status),
    status: row.status,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}
