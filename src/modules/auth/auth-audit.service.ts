import { Injectable, Logger } from '@nestjs/common';

import { JwtFailureCategory } from './auth-token.service';

export interface AuthAuditEntry {
  event: string;
  result: string;
  requestId?: string;
  userId?: string;
  subjectRef?: string;
  method?: string;
  attemptId?: string;
  category?:
    | JwtFailureCategory
    | 'missing'
    | 'user_inactive'
    | 'database'
    | 'smtp'
    | 'signature';
  limit?: 'ip' | 'email_ip' | 'send';
}

@Injectable()
export class AuthAuditService {
  private readonly logger = new Logger(AuthAuditService.name);

  log(entry: AuthAuditEntry): void {
    const payload: Record<string, string> = {
      event: entry.event,
      result: entry.result,
      at: new Date().toISOString(),
    };

    if (entry.requestId) {
      payload.requestId = entry.requestId;
    }
    if (entry.userId) {
      payload.userId = entry.userId;
    }
    if (entry.subjectRef) {
      payload.subjectRef = entry.subjectRef;
    }
    if (entry.method) {
      payload.method = entry.method;
    }
    if (entry.attemptId) {
      payload.attemptId = entry.attemptId;
    }
    if (entry.category) {
      payload.category = entry.category;
    }
    if (entry.limit) {
      payload.limit = entry.limit;
    }

    this.logger.log(JSON.stringify(payload));
  }
}
