import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { LocalPhotoStorage } from './local-photo-storage';

describe('LocalPhotoStorage', () => {
  it('reads a stored object and hides a missing or unsafe key', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'photos-'));
    const storage = new LocalPhotoStorage(directory);
    await writeFile(join(directory, 'avatar.webp'), Buffer.from('webp'));

    const found = await storage.read('avatar.webp');
    expect(found.status).toBe('found');
    if (found.status === 'found') {
      found.stream.destroy();
    }

    await expect(storage.read('missing.webp')).resolves.toEqual({
      status: 'not_found',
    });
    await expect(storage.read('../secret.webp')).resolves.toEqual({
      status: 'not_found',
    });
  });
});
