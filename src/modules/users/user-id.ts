const USER_ID = /^[A-Za-z0-9_-]{1,128}$/;

export function isUserId(value: string): boolean {
  return USER_ID.test(value);
}

export function profileUserIdFromPath(
  method: string,
  url: string,
): string | null {
  if (method.toUpperCase() !== 'GET') {
    return null;
  }
  const path = url.split('?')[0] ?? '';
  const match = /^\/users\/([^/]+)(?:\/photo)?$/.exec(path);
  return match?.[1] ?? null;
}
