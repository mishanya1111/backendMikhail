import { Injectable } from '@nestjs/common';

const WINDOW_MS = 60_000;
const SELF_LIMIT = 120;
const FOREIGN_LIMIT = 60;

@Injectable()
export class ProfileReadLimitService {
  private readonly hits = new Map<string, number[]>();

  consume(
    actorUserId: string,
    scope: 'self' | 'foreign',
  ): { allowed: boolean; retryAfterSeconds: number } {
    const key = `${actorUserId}:${scope}`;
    const now = Date.now();
    const recent = (this.hits.get(key) ?? []).filter(
      (stamp) => now - stamp < WINDOW_MS,
    );
    const limit = scope === 'self' ? SELF_LIMIT : FOREIGN_LIMIT;
    if (recent.length >= limit) {
      this.hits.set(key, recent);
      const oldest = recent[0] ?? now;
      return {
        allowed: false,
        retryAfterSeconds: Math.max(
          1,
          Math.ceil((WINDOW_MS - (now - oldest)) / 1000),
        ),
      };
    }
    recent.push(now);
    this.hits.set(key, recent);
    return { allowed: true, retryAfterSeconds: 0 };
  }
}
