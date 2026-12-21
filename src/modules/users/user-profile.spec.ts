import { UserStatus } from './entities/user.entity';
import { ProfileReadLimitService } from './profile-read-limit.service';
import { buildPhotoUrl, toSafeProfile } from './user-profile';
import { isUserId } from './user-id';

describe('user profile view', () => {
  it('accepts only the canonical userId alphabet', () => {
    expect(isUserId('11111111-1111-4111-8111-111111111111')).toBe(true);
    expect(isUserId('bad id')).toBe(false);
    expect(isUserId('')).toBe(false);
  });

  it('builds a protected photo URL and hides deleting photos', () => {
    const profile = toSafeProfile(
      {
        id: 'user-1',
        email: 'a@example.com',
        displayName: null,
        photoKey: 'avatar.webp',
        status: UserStatus.ACTIVE,
        createdAt: new Date('2026-01-02T03:04:05.000Z'),
        updatedAt: new Date('2026-01-02T03:04:05.000Z'),
      },
      'https://localhost:3007/',
    );
    expect(profile).toEqual({
      id: 'user-1',
      email: 'a@example.com',
      displayName: null,
      photoUrl: 'https://localhost:3007/users/user-1/photo',
      status: UserStatus.ACTIVE,
      createdAt: '2026-01-02T03:04:05.000Z',
      updatedAt: '2026-01-02T03:04:05.000Z',
    });
    expect(
      buildPhotoUrl(
        'https://localhost:3007',
        'user-1',
        'avatar.webp',
        UserStatus.DELETING,
      ),
    ).toBeNull();
  });

  it('limits self reads to 120 and foreign reads to 60 per minute', () => {
    const limits = new ProfileReadLimitService();
    for (let index = 0; index < 120; index += 1) {
      expect(limits.consume('actor', 'self').allowed).toBe(true);
    }
    expect(limits.consume('actor', 'self').allowed).toBe(false);
    for (let index = 0; index < 60; index += 1) {
      expect(limits.consume('actor', 'foreign').allowed).toBe(true);
    }
    expect(limits.consume('actor', 'foreign').allowed).toBe(false);
  });
});
