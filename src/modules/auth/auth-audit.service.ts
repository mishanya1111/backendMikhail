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
    | 'signature'
    | 'permission_denied'
    | 'ownership_denied'
    | 'csrf_rejected'
    | 'users'
    | 'rbac_version'
    | 'rbac_snapshot'
    | 'route_configuration'
    | 'storage'
    | 'photo_mismatch'
    | 'users@read'
    | 'users@read_any';
  limit?: 'ip' | 'email_ip' | 'send';
  operation?: string;
  permission?: string;
  action?: string;
  policyVersion?: string;
  entityType?: string;
  entityId?: string;
  actorUserId?: string;
  targetUserId?: string;
  scope?: 'self' | 'foreign';
  path?: string;
  durationMs?: string;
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
    if (entry.operation) {
      payload.operation = entry.operation;
    }
    if (entry.permission) {
      payload.permission = entry.permission;
    }
    if (entry.action) {
      payload.action = entry.action;
    }
    if (entry.policyVersion) {
      payload.policyVersion = entry.policyVersion;
    }
    if (entry.entityType) {
      payload.entityType = entry.entityType;
    }
    if (entry.entityId) {
      payload.entityId = entry.entityId;
    }
    if (entry.actorUserId) {
      payload.actorUserId = entry.actorUserId;
    }
    if (entry.targetUserId) {
      payload.targetUserId = entry.targetUserId;
    }
    if (entry.scope) {
      payload.scope = entry.scope;
    }
    if (entry.path) {
      payload.path = entry.path;
    }
    if (entry.durationMs) {
      payload.durationMs = entry.durationMs;
    }

    this.logger.log(JSON.stringify(payload));
  }
}
