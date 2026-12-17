import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { IsNull, Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { ConfigService } from '../../core/config/config.service';
import { UserStatus } from '../users/entities/user.entity';
import { UsersService } from '../users/users.service';
import { AuthAuditService } from './auth-audit.service';
import {
  AuthCookieReply,
  CookieSameSite,
  setAuthCookies,
  trustedOriginList,
} from './auth-cookies';
import { AuthCryptoService } from './auth-crypto.service';
import { AuthTokenService } from './auth-token.service';
import {
  LOGIN_CHALLENGE_TTL_SECONDS,
  LOGIN_RESEND_COOLDOWN_SECONDS,
  LOGIN_MAX_OTP_ATTEMPTS,
} from './auth.constants';
import {
  TokenSignFailedError,
  challengeDeliveryFailed,
  invalidChallenge,
  invalidCredentials,
  tooManyRequests,
  unavailable,
} from './auth.errors';
import { ConfirmLoginDto } from './dto/confirm-login.dto';
import { LoginDto } from './dto/login.dto';
import { ResendLoginDto } from './dto/resend-login.dto';
import {
  LoginAttempt,
  LoginAttemptCloseReason,
  LoginChallengeMethod,
} from './entities/login-attempt.entity';
import { LoginFailureLimitService } from './login-failure-limit.service';
import { MailService } from '../../core/mail/mail.service';
import { isPersistenceFailure } from './persistence.error';

export interface AuthHttpContext {
  requestId: string;
  ip: string;
  reply: AuthCookieReply;
  sameSite: CookieSameSite;
}

export interface ChallengeBody {
  confirmationRequired: true;
  method: LoginChallengeMethod;
  attemptId: string;
  expiresInSeconds: number;
  resendAfterSeconds: number;
}

type LoginResult =
  | { kind: 'authenticated' }
  | { kind: 'challenge'; body: ChallengeBody };

type SecretKind = 'otp' | 'magic_link';

interface ParsedSecret {
  attemptId: string;
  secret: string;
  kind: SecretKind;
}

type IssueResult =
  | { kind: 'invalid_credentials' }
  | { kind: 'cooldown'; retryAfterSeconds: number }
  | {
      kind: 'created';
      attemptId: string;
      method: LoginChallengeMethod;
      rawSecret: string;
    };

type ConfirmCause = 'closed' | 'expired' | 'mismatch' | 'exhausted_now';

type ConfirmResult =
  | { kind: 'invalid_credentials' }
  | { kind: 'exhausted' }
  | { kind: 'invalid'; cause: ConfirmCause }
  | {
      kind: 'confirmed';
      tokens: { accessToken: string; refreshToken: string };
    };

type ResendResult =
  | { kind: 'invalid' }
  | { kind: 'exhausted' }
  | { kind: 'invalid_credentials' }
  | { kind: 'cooldown'; retryAfterSeconds: number }
  | {
      kind: 'resent';
      attemptId: string;
      method: LoginChallengeMethod;
      rawSecret: string;
    };

@Injectable()
export class LoginService {
  constructor(
    @InjectRepository(LoginAttempt)
    private readonly attempts: Repository<LoginAttempt>,
    private readonly usersService: UsersService,
    private readonly cryptoService: AuthCryptoService,
    private readonly tokens: AuthTokenService,
    private readonly mailService: MailService,
    private readonly configService: ConfigService,
    private readonly failureLimit: LoginFailureLimitService,
    private readonly audit: AuthAuditService,
  ) {}

  async login(dto: LoginDto, ctx: AuthHttpContext): Promise<LoginResult> {
    const limit = this.failureLimit.check(dto.email, ctx.ip);
    if (limit.blocked) {
      this.audit.log({
        event: 'login_rate_limit',
        result: 'rejected',
        requestId: ctx.requestId,
        limit: 'email_ip',
        subjectRef: this.cryptoService.auditSubjectRef(dto.email),
      });
      throw tooManyRequests(limit.retryAfterSeconds);
    }

    const user = await this.readUser(dto.email, ctx.requestId);
    const passwordMatches = user
      ? await this.cryptoService.verifyPassword(dto.password, user.passwordHash)
      : await this.cryptoService.verifyDummyPassword(dto.password);

    if (!user || !passwordMatches || user.status !== UserStatus.ACTIVE) {
      this.failureLimit.record(dto.email, ctx.ip);
      this.audit.log({
        event: 'login_failed',
        result: 'invalid_credentials',
        requestId: ctx.requestId,
        ...(user
          ? { userId: user.id }
          : { subjectRef: this.cryptoService.auditSubjectRef(dto.email) }),
      });
      throw invalidCredentials();
    }

    if (!this.confirmationEnabled()) {
      const tokens = this.signOrUnavailable(user.id, ctx.requestId);
      setAuthCookies(ctx.reply, tokens, ctx.sameSite);
      this.audit.log({
        event: 'login_succeeded',
        result: 'authenticated',
        requestId: ctx.requestId,
        userId: user.id,
      });
      return { kind: 'authenticated' };
    }

    return this.startChallenge(user.id, user.email, ctx);
  }

  async confirm(
    dto: ConfirmLoginDto,
    ctx: AuthHttpContext,
  ): Promise<LoginResult> {
    const parsed = this.parseConfirm(dto);
    const preview = await this.readAttempt(parsed.attemptId, ctx.requestId);
    if (!preview) {
      this.audit.log({
        event: 'login_challenge_rejected',
        result: 'invalid',
        requestId: ctx.requestId,
        attemptId: parsed.attemptId,
      });
      throw invalidChallenge();
    }

    const outcome = await this.guardPersistence(
      ctx.requestId,
      preview.userId,
      () => this.confirmLocked(preview.userId, parsed),
    );

    if (outcome.kind === 'invalid_credentials') {
      this.audit.log({
        event: 'login_challenge_rejected',
        result: 'invalid_credentials',
        category: 'user_inactive',
        requestId: ctx.requestId,
        userId: preview.userId,
        attemptId: parsed.attemptId,
      });
      throw invalidCredentials();
    }

    if (outcome.kind === 'exhausted') {
      this.audit.log({
        event: 'login_challenge_exhausted',
        result: 'rejected',
        requestId: ctx.requestId,
        userId: preview.userId,
        attemptId: parsed.attemptId,
      });
      throw tooManyRequests();
    }

    if (outcome.kind === 'invalid') {
      this.audit.log({
        event:
          outcome.cause === 'expired'
            ? 'login_challenge_expired'
            : outcome.cause === 'exhausted_now'
              ? 'login_challenge_exhausted'
              : 'login_challenge_rejected',
        result: 'invalid',
        requestId: ctx.requestId,
        userId: preview.userId,
        attemptId: parsed.attemptId,
      });
      throw invalidChallenge();
    }

    setAuthCookies(ctx.reply, outcome.tokens, ctx.sameSite);
    this.audit.log({
      event: 'login_challenge_confirmed',
      result: 'authenticated',
      requestId: ctx.requestId,
      userId: preview.userId,
      attemptId: parsed.attemptId,
      method: parsed.kind,
    });
    return { kind: 'authenticated' };
  }

  async resend(
    dto: ResendLoginDto,
    ctx: AuthHttpContext,
  ): Promise<ChallengeBody> {
    const preview = await this.readAttempt(dto.attemptId, ctx.requestId);
    if (!preview) {
      this.audit.log({
        event: 'login_challenge_rejected',
        result: 'invalid',
        requestId: ctx.requestId,
        attemptId: dto.attemptId,
      });
      throw invalidChallenge();
    }

    const outcome = await this.guardPersistence(
      ctx.requestId,
      preview.userId,
      () => this.rotateAttempt(preview.userId, dto.attemptId),
    );

    if (outcome.kind === 'invalid') {
      this.audit.log({
        event: 'login_challenge_rejected',
        result: 'invalid',
        requestId: ctx.requestId,
        userId: preview.userId,
        attemptId: dto.attemptId,
      });
      throw invalidChallenge();
    }

    if (outcome.kind === 'exhausted') {
      this.audit.log({
        event: 'login_challenge_exhausted',
        result: 'rejected',
        requestId: ctx.requestId,
        userId: preview.userId,
        attemptId: dto.attemptId,
      });
      throw tooManyRequests();
    }

    if (outcome.kind === 'invalid_credentials') {
      this.audit.log({
        event: 'login_challenge_rejected',
        result: 'invalid_credentials',
        category: 'user_inactive',
        requestId: ctx.requestId,
        userId: preview.userId,
        attemptId: dto.attemptId,
      });
      throw invalidCredentials();
    }

    if (outcome.kind === 'cooldown') {
      this.audit.log({
        event: 'login_rate_limit',
        result: 'rejected',
        requestId: ctx.requestId,
        userId: preview.userId,
        attemptId: dto.attemptId,
        limit: 'send',
      });
      throw tooManyRequests(outcome.retryAfterSeconds);
    }

    await this.deliverSecret({
      to: await this.emailOf(preview.userId),
      method: outcome.method,
      attemptId: outcome.attemptId,
      rawSecret: outcome.rawSecret,
      requestId: ctx.requestId,
      userId: preview.userId,
      delivery: 'resend',
    });

    this.audit.log({
      event: 'login_challenge_resent',
      result: 'sent',
      requestId: ctx.requestId,
      userId: preview.userId,
      attemptId: outcome.attemptId,
      method: outcome.method,
    });

    return this.challengeBody(outcome.method, outcome.attemptId);
  }

  @Transactional()
  async issueAttempt(userId: string): Promise<IssueResult> {
    const lockedUser = await this.usersService.lockById(userId);
    const previous = await this.attempts.findOne({
      where: { userId, consumedAt: IsNull() },
      lock: { mode: 'pessimistic_write' },
    });

    if (!lockedUser || lockedUser.status !== UserStatus.ACTIVE) {
      return { kind: 'invalid_credentials' };
    }

    const now = new Date();
    if (previous) {
      const retryAfterSeconds = this.cooldownRemaining(
        previous.lastSentAt,
        now,
      );
      if (retryAfterSeconds > 0) {
        return { kind: 'cooldown', retryAfterSeconds };
      }
      previous.consumedAt = now;
      previous.consumedReason = LoginAttemptCloseReason.REPLACED;
      await this.attempts.save(previous);
    }

    const method = this.currentMethod();
    const rawSecret = this.newSecret(method);
    const attempt = this.attempts.create({
      userId,
      method,
      secretHash: this.cryptoService.computeLoginChallengeHmac(rawSecret),
      attempts: 0,
      lastSentAt: now,
      consumedAt: null,
      consumedReason: null,
    });
    const saved = await this.attempts.save(attempt);
    return { kind: 'created', attemptId: saved.id, method, rawSecret };
  }

  @Transactional()
  async confirmLocked(
    userId: string,
    parsed: ParsedSecret,
  ): Promise<ConfirmResult> {
    const user = await this.usersService.lockById(userId);
    const attempt = await this.attempts.findOne({
      where: { id: parsed.attemptId },
      lock: { mode: 'pessimistic_write' },
    });

    if (!attempt || attempt.userId !== userId) {
      return { kind: 'invalid', cause: 'closed' };
    }

    if (attempt.consumedReason === LoginAttemptCloseReason.ATTEMPTS_EXHAUSTED) {
      return { kind: 'exhausted' };
    }

    if (attempt.consumedAt !== null || attempt.consumedReason !== null) {
      return { kind: 'invalid', cause: 'closed' };
    }

    if (this.isExpired(attempt.lastSentAt)) {
      return { kind: 'invalid', cause: 'expired' };
    }

    if (!user || user.status !== UserStatus.ACTIVE) {
      attempt.consumedAt = new Date();
      attempt.consumedReason = LoginAttemptCloseReason.USER_INACTIVE;
      await this.attempts.save(attempt);
      return { kind: 'invalid_credentials' };
    }

    const providedHash = this.cryptoService.computeLoginChallengeHmac(
      parsed.secret,
    );
    const matches = this.cryptoService.safeCompareHex(
      attempt.secretHash,
      providedHash,
    );
    const methodMatches =
      (attempt.method === LoginChallengeMethod.OTP && parsed.kind === 'otp') ||
      (attempt.method === LoginChallengeMethod.MAGIC_LINK &&
        parsed.kind === 'magic_link');

    if (!matches || !methodMatches) {
      if (
        attempt.method === LoginChallengeMethod.OTP &&
        parsed.kind === 'otp'
      ) {
        attempt.attempts += 1;
        const exhausted = attempt.attempts >= LOGIN_MAX_OTP_ATTEMPTS;
        if (exhausted) {
          attempt.consumedAt = new Date();
          attempt.consumedReason = LoginAttemptCloseReason.ATTEMPTS_EXHAUSTED;
        }
        await this.attempts.save(attempt);
        return {
          kind: 'invalid',
          cause: exhausted ? 'exhausted_now' : 'mismatch',
        };
      }
      return { kind: 'invalid', cause: 'mismatch' };
    }

    let tokens: { accessToken: string; refreshToken: string };
    try {
      tokens = this.tokens.signPair(user.id);
    } catch (error) {
      if (error instanceof TokenSignFailedError) {
        throw error;
      }
      throw new TokenSignFailedError();
    }

    attempt.consumedAt = new Date();
    attempt.consumedReason = LoginAttemptCloseReason.CONFIRMED;
    await this.attempts.save(attempt);
    return { kind: 'confirmed', tokens };
  }

  @Transactional()
  async rotateAttempt(
    userId: string,
    attemptId: string,
  ): Promise<ResendResult> {
    const user = await this.usersService.lockById(userId);
    const attempt = await this.attempts.findOne({
      where: { id: attemptId },
      lock: { mode: 'pessimistic_write' },
    });

    if (!attempt || attempt.userId !== userId) {
      return { kind: 'invalid' };
    }

    if (attempt.consumedReason === LoginAttemptCloseReason.ATTEMPTS_EXHAUSTED) {
      return { kind: 'exhausted' };
    }

    if (attempt.consumedAt !== null || attempt.consumedReason !== null) {
      return { kind: 'invalid' };
    }

    if (!user || user.status !== UserStatus.ACTIVE) {
      attempt.consumedAt = new Date();
      attempt.consumedReason = LoginAttemptCloseReason.USER_INACTIVE;
      await this.attempts.save(attempt);
      return { kind: 'invalid_credentials' };
    }

    const now = new Date();
    const retryAfterSeconds = this.cooldownRemaining(attempt.lastSentAt, now);
    if (retryAfterSeconds > 0) {
      return { kind: 'cooldown', retryAfterSeconds };
    }

    const rawSecret = this.newSecret(attempt.method);
    attempt.secretHash =
      this.cryptoService.computeLoginChallengeHmac(rawSecret);
    attempt.lastSentAt = now;
    attempt.attempts = 0;
    await this.attempts.save(attempt);
    return {
      kind: 'resent',
      attemptId: attempt.id,
      method: attempt.method,
      rawSecret,
    };
  }

  private async startChallenge(
    userId: string,
    email: string,
    ctx: AuthHttpContext,
  ): Promise<LoginResult> {
    const open = await this.guardPersistence(ctx.requestId, userId, () =>
      this.attempts.findOne({ where: { userId, consumedAt: IsNull() } }),
    );
    if (open) {
      const retryAfterSeconds = this.cooldownRemaining(
        open.lastSentAt,
        new Date(),
      );
      if (retryAfterSeconds > 0) {
        this.audit.log({
          event: 'login_rate_limit',
          result: 'rejected',
          requestId: ctx.requestId,
          userId,
          attemptId: open.id,
          method: open.method,
          limit: 'send',
        });
        throw tooManyRequests(retryAfterSeconds);
      }
    }

    const issued = await this.guardPersistence(ctx.requestId, userId, () =>
      this.issueAttempt(userId),
    );

    if (issued.kind === 'invalid_credentials') {
      this.audit.log({
        event: 'login_failed',
        result: 'invalid_credentials',
        category: 'user_inactive',
        requestId: ctx.requestId,
        userId,
      });
      throw invalidCredentials();
    }

    if (issued.kind === 'cooldown') {
      this.audit.log({
        event: 'login_rate_limit',
        result: 'rejected',
        requestId: ctx.requestId,
        userId,
        limit: 'send',
      });
      throw tooManyRequests(issued.retryAfterSeconds);
    }

    await this.deliverSecret({
      to: email,
      method: issued.method,
      attemptId: issued.attemptId,
      rawSecret: issued.rawSecret,
      requestId: ctx.requestId,
      userId,
      delivery: 'login',
    });

    this.audit.log({
      event: 'login_challenge_created',
      result: 'sent',
      requestId: ctx.requestId,
      userId,
      attemptId: issued.attemptId,
      method: issued.method,
    });

    return {
      kind: 'challenge',
      body: this.challengeBody(issued.method, issued.attemptId),
    };
  }

  private async deliverSecret(params: {
    to: string;
    method: LoginChallengeMethod;
    attemptId: string;
    rawSecret: string;
    requestId: string;
    userId: string;
    delivery: 'login' | 'resend';
  }): Promise<void> {
    const token =
      params.method === LoginChallengeMethod.OTP
        ? params.rawSecret
        : `${params.attemptId}.${params.rawSecret}`;
    const link =
      params.method === LoginChallengeMethod.MAGIC_LINK
        ? `${this.frontendOrigin()}/login/confirm#${token}`
        : undefined;

    try {
      await this.mailService.sendLoginChallengeEmail({
        to: params.to,
        method: params.method,
        attemptId: params.attemptId,
        secret: token,
        link,
      });
    } catch {
      this.audit.log({
        event: 'dependency_unavailable',
        result: 'smtp',
        category: 'smtp',
        requestId: params.requestId,
        userId: params.userId,
        attemptId: params.attemptId,
        method: params.method,
      });
      if (params.delivery === 'login') {
        throw challengeDeliveryFailed({
          method: params.method,
          attemptId: params.attemptId,
          retryAfterSeconds: LOGIN_RESEND_COOLDOWN_SECONDS,
        });
      }
      throw unavailable();
    }
  }

  private async readUser(email: string, requestId: string) {
    try {
      return await this.usersService.findByEmail(email);
    } catch (error) {
      if (isPersistenceFailure(error)) {
        this.audit.log({
          event: 'dependency_unavailable',
          result: 'database',
          category: 'database',
          requestId,
          subjectRef: this.cryptoService.auditSubjectRef(email),
        });
        throw unavailable();
      }
      throw error;
    }
  }

  private async readAttempt(attemptId: string, requestId: string) {
    try {
      return await this.attempts.findOne({
        where: { id: attemptId },
        select: { id: true, userId: true },
      });
    } catch (error) {
      if (isPersistenceFailure(error)) {
        this.audit.log({
          event: 'dependency_unavailable',
          result: 'database',
          category: 'database',
          requestId,
          attemptId,
        });
        throw unavailable();
      }
      throw error;
    }
  }

  private async emailOf(userId: string): Promise<string> {
    const user = await this.usersService.findById(userId);
    if (!user) {
      throw unavailable();
    }
    return user.email;
  }

  private signOrUnavailable(userId: string, requestId: string) {
    try {
      return this.tokens.signPair(userId);
    } catch {
      this.audit.log({
        event: 'dependency_unavailable',
        result: 'signature',
        category: 'signature',
        requestId,
        userId,
      });
      throw unavailable();
    }
  }

  private async guardPersistence<T>(
    requestId: string,
    userId: string | undefined,
    work: () => Promise<T>,
  ): Promise<T> {
    try {
      return await work();
    } catch (error) {
      if (error instanceof TokenSignFailedError) {
        this.audit.log({
          event: 'dependency_unavailable',
          result: 'signature',
          category: 'signature',
          requestId,
          userId,
        });
        throw unavailable();
      }
      if (isPersistenceFailure(error)) {
        this.audit.log({
          event: 'dependency_unavailable',
          result: 'database',
          category: 'database',
          requestId,
          userId,
        });
        throw unavailable();
      }
      throw error;
    }
  }

  private parseConfirm(dto: ConfirmLoginDto): ParsedSecret {
    if (dto.token) {
      const dot = dto.token.indexOf('.');
      return {
        attemptId: dto.token.slice(0, dot),
        secret: dto.token.slice(dot + 1),
        kind: 'magic_link',
      };
    }
    return {
      attemptId: dto.attemptId ?? '',
      secret: dto.code ?? '',
      kind: 'otp',
    };
  }

  private confirmationEnabled(): boolean {
    return this.configService.get('LOGIN_EMAIL_CONFIRMATION_ENABLED') === true;
  }

  private currentMethod(): LoginChallengeMethod {
    return this.configService.get('LOGIN_EMAIL_CONFIRMATION_METHOD') ===
      'magic_link'
      ? LoginChallengeMethod.MAGIC_LINK
      : LoginChallengeMethod.OTP;
  }

  private newSecret(method: LoginChallengeMethod): string {
    return method === LoginChallengeMethod.OTP
      ? this.cryptoService.generateOtpCode()
      : this.cryptoService.generateLoginMagicSecret();
  }

  private cooldownRemaining(lastSentAt: Date, now: Date): number {
    const elapsed = now.getTime() - lastSentAt.getTime();
    const cooldownMs = LOGIN_RESEND_COOLDOWN_SECONDS * 1000;
    if (elapsed >= cooldownMs) {
      return 0;
    }
    return Math.max(1, Math.ceil((cooldownMs - elapsed) / 1000));
  }

  private isExpired(lastSentAt: Date): boolean {
    return (
      Date.now() >= lastSentAt.getTime() + LOGIN_CHALLENGE_TTL_SECONDS * 1000
    );
  }

  private frontendOrigin(): string {
    const origins = trustedOriginList(
      this.configService.get('TRUSTED_FRONTEND_ORIGINS'),
    );
    return origins[0] ?? 'http://localhost';
  }

  private challengeBody(
    method: LoginChallengeMethod,
    attemptId: string,
  ): ChallengeBody {
    return {
      confirmationRequired: true,
      method,
      attemptId,
      expiresInSeconds: LOGIN_CHALLENGE_TTL_SECONDS,
      resendAfterSeconds: LOGIN_RESEND_COOLDOWN_SECONDS,
    };
  }
}
