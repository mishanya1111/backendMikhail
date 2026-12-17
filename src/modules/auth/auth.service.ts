import {
  BadRequestException,
  ConflictException,
  HttpException,
  HttpStatus,
  Injectable,
  Logger,
} from '@nestjs/common';
import { ModuleRef } from '@nestjs/core';
import { InjectRepository } from '@nestjs/typeorm';
import { IsNull, QueryFailedError, Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { ConfigService } from '../../core/config/config.service';
import { User, UserStatus } from '../users/entities/user.entity';
import { UsersService } from '../users/users.service';
import { AuthCryptoService } from './auth-crypto.service';
import { ConfirmRegistrationDto } from './dto/confirm-registration.dto';
import { RegisterDto } from './dto/register.dto';
import { ResendConfirmationDto } from './dto/resend-confirmation.dto';
import {
  ConfirmationMethod,
  RegistrationAttempt,
} from './entities/registration-attempt.entity';
import { MailService } from '../../core/mail/mail.service';
import { RbacAssignmentService } from '../authorization/rbac-assignment.service';

const MAX_OTP_ATTEMPTS = 5;

@Injectable()
export class AuthService {
  private readonly logger = new Logger(AuthService.name);

  constructor(
    @InjectRepository(RegistrationAttempt)
    private readonly attemptsRepository: Repository<RegistrationAttempt>,
    private readonly usersService: UsersService,
    private readonly cryptoService: AuthCryptoService,
    private readonly mailService: MailService,
    private readonly configService: ConfigService,
    private readonly moduleRef: ModuleRef,
  ) {}

  /**
   * 1. POST /auth/register
   */
  async register(dto: RegisterDto) {
    const email = dto.email;

    const existingUser = await this.usersService.findByEmail(email);
    if (existingUser) {
      this.logger.warn(
        `Registration rejected: email already exists (${email})`,
      );
      throw new ConflictException('Email is already registered');
    }

    const passwordHash = await this.cryptoService.hashPassword(dto.password);

    const confirmationEnabled = Boolean(
      this.configService.get('AUTH_REGISTER_CONFIRMATION_ENABLED'),
    );

    if (!confirmationEnabled) {
      const user = await this.createUserSafely(
        email,
        passwordHash,
        UserStatus.ACTIVE,
      );

      this.logger.log(`User registered immediately as active: ${user.id}`);

      return {
        id: user.id,
        email: user.email,
        status: user.status,
      };
    }

    const { user, attempt, rawSecret, ttlSeconds, cooldownSeconds } =
      await this.createPendingRegistration(email, passwordHash);

    this.logger.log(
      `User registered as pending (${user.id}), attempt ${attempt.id} (${attempt.method})`,
    );

    // 5. Отправляем письмо ПОСЛЕ коммита транзакции.
    // Если почта упадёт (503), user (pending) и attempt останутся в БД (п. 1.3.1 ТЗ).
    await this.mailService.sendConfirmationEmail({
      to: user.email,
      method: attempt.method,
      secret: rawSecret,
      expiresInSeconds: ttlSeconds,
    });

    return {
      confirmationRequired: true,
      method: attempt.method,
      attemptId: attempt.id,
      expiresInSeconds: ttlSeconds,
      resendAfterSeconds: cooldownSeconds,
    };
  }

  @Transactional()
  protected async createUserSafely(
    email: string,
    passwordHash: string,
    status: UserStatus,
  ): Promise<User> {
    try {
      const user = await this.usersService.createUser({
        email,
        passwordHash,
        status,
      });
      if (status === UserStatus.ACTIVE) {
        await this.moduleRef
          .get(RbacAssignmentService, { strict: false })
          .assignDefaultUserRole(user.id);
      }
      return user;
    } catch (error) {
      if (this.isUniqueViolationError(error)) {
        this.logger.warn(
          `Registration race condition caught for email: ${email}`,
        );
        throw new ConflictException('Email is already registered');
      }
      throw error;
    }
  }

  @Transactional()
  protected async createPendingRegistration(
    email: string,
    passwordHash: string,
  ) {
    const user = await this.createUserSafely(
      email,
      passwordHash,
      UserStatus.PENDING,
    );

    const method =
      (this.configService.get(
        'AUTH_REGISTER_CONFIRMATION_METHOD',
      ) as ConfirmationMethod) || ConfirmationMethod.OTP;

    const ttlSeconds =
      Number(this.configService.get('AUTH_CONFIRMATION_TTL_SECONDS')) || 600;
    const cooldownSeconds =
      Number(this.configService.get('AUTH_RESEND_COOLDOWN_SECONDS')) || 60;

    const rawSecret =
      method === ConfirmationMethod.OTP
        ? this.cryptoService.generateOtpCode()
        : this.cryptoService.generateMagicLinkToken();

    const secretHash = this.cryptoService.computeSecretHmac(rawSecret);

    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);

    const attempt = this.attemptsRepository.create({
      userId: user.id,
      method,
      secretHash,
      attemptsCount: 0,
      expiresAt,
      lastSentAt: now,
      consumedAt: null,
    });

    const savedAttempt = await this.attemptsRepository.save(attempt);

    return {
      user,
      attempt: savedAttempt,
      rawSecret,
      ttlSeconds,
      cooldownSeconds,
    };
  }

  /**
   * 2. POST /auth/register/confirm
   */
  async confirmRegistration(dto: ConfirmRegistrationDto) {
    const now = new Date();

    let attempt: RegistrationAttempt | null = null;

    if (dto.token) {
      const tokenHash = this.cryptoService.computeSecretHmac(dto.token);
      attempt = await this.attemptsRepository.findOne({
        where: {
          secretHash: tokenHash,
          method: ConfirmationMethod.MAGIC_LINK,
          consumedAt: IsNull(),
        },
      });
    } else if (dto.attemptId && dto.code) {
      attempt = await this.attemptsRepository.findOne({
        where: {
          id: dto.attemptId,
          method: ConfirmationMethod.OTP,
        },
      });

      if (attempt && attempt.attemptsCount >= MAX_OTP_ATTEMPTS) {
        this.logger.warn(
          `Confirmation rejected: max OTP attempts reached for ${attempt.id}`,
        );
        throw new HttpException(
          'Maximum confirmation attempts exceeded',
          HttpStatus.TOO_MANY_REQUESTS,
        );
      }

      if (attempt && attempt.consumedAt !== null) {
        attempt = null;
      }
    }

    if (!attempt) {
      this.logger.warn(
        'Confirmation failed: attempt not found or already consumed',
      );
      throw new BadRequestException('Invalid or expired confirmation secret');
    }

    if (attempt.expiresAt <= now) {
      this.logger.warn(`Confirmation failed: attempt ${attempt.id} expired`);
      throw new BadRequestException('Invalid or expired confirmation secret');
    }

    const providedSecret = dto.token ?? dto.code!;
    const providedHash = this.cryptoService.computeSecretHmac(providedSecret);
    const isValid = this.cryptoService.safeCompareHex(
      attempt.secretHash,
      providedHash,
    );

    if (!isValid) {
      const nextCount = attempt.attemptsCount + 1;
      const isLimitReached = nextCount >= MAX_OTP_ATTEMPTS;

      await this.attemptsRepository.update(
        { id: attempt.id },
        {
          attemptsCount: nextCount,
          consumedAt: isLimitReached ? now : null,
        },
      );

      this.logger.warn(
        `Confirmation failed for attempt ${attempt.id}: invalid secret (attempt ${nextCount}/${MAX_OTP_ATTEMPTS})`,
      );

      throw new BadRequestException('Invalid or expired confirmation secret');
    }

    const user = await this.completeActivation(attempt.id, attempt.userId, now);

    this.logger.log(
      `User ${user.id} confirmed email via attempt ${attempt.id}`,
    );

    return {
      id: user.id,
      email: user.email,
      status: user.status,
    };
  }

  @Transactional()
  protected async completeActivation(
    attemptId: string,
    userId: string,
    consumedAt: Date,
  ): Promise<User> {
    await this.attemptsRepository.update({ id: attemptId }, { consumedAt });
    const user = await this.usersService.activateUser(userId);
    await this.grantDefaultRole(user.id);
    return user;
  }

  /**
   * 3. POST /auth/register/resend
   */
  async resendConfirmation(dto: ResendConfirmationDto) {
    const user = await this.usersService.findByEmail(dto.email);

    if (!user || user.status !== UserStatus.PENDING) {
      this.logger.warn(
        `Resend rejected: user not found or already active (${dto.email})`,
      );
      throw new BadRequestException(
        'Confirmation is not required for this email',
      );
    }

    const cooldownSeconds =
      Number(this.configService.get('AUTH_RESEND_COOLDOWN_SECONDS')) || 60;
    const ttlSeconds =
      Number(this.configService.get('AUTH_CONFIRMATION_TTL_SECONDS')) || 600;

    const latestAttempt = await this.attemptsRepository.findOne({
      where: { userId: user.id },
      order: { createdAt: 'DESC' },
    });

    const now = new Date();
    if (latestAttempt) {
      const elapsedMs = now.getTime() - latestAttempt.lastSentAt.getTime();
      if (elapsedMs < cooldownSeconds * 1000) {
        this.logger.warn(`Resend rate-limited (cooldown) for user ${user.id}`);
        throw new HttpException(
          `Please wait ${cooldownSeconds} seconds before requesting a new code`,
          HttpStatus.TOO_MANY_REQUESTS,
        );
      }
    }

    const method =
      latestAttempt?.method ??
      ((this.configService.get(
        'AUTH_REGISTER_CONFIRMATION_METHOD',
      ) as ConfirmationMethod) ||
        ConfirmationMethod.OTP);

    const { newAttempt, rawSecret } = await this.reissueAttempt(
      user.id,
      method,
      ttlSeconds,
      now,
    );

    this.logger.log(
      `Reissued confirmation attempt ${newAttempt.id} (${method}) for user ${user.id}`,
    );

    await this.mailService.sendConfirmationEmail({
      to: user.email,
      method,
      secret: rawSecret,
      expiresInSeconds: ttlSeconds,
    });

    return {
      confirmationRequired: true,
      method,
      attemptId: newAttempt.id,
      expiresInSeconds: ttlSeconds,
      resendAfterSeconds: cooldownSeconds,
    };
  }

  @Transactional()
  protected async reissueAttempt(
    userId: string,
    method: ConfirmationMethod,
    ttlSeconds: number,
    now: Date,
  ) {
    await this.attemptsRepository.update(
      { userId, consumedAt: IsNull() },
      { consumedAt: now },
    );

    const rawSecret =
      method === ConfirmationMethod.OTP
        ? this.cryptoService.generateOtpCode()
        : this.cryptoService.generateMagicLinkToken();

    const secretHash = this.cryptoService.computeSecretHmac(rawSecret);
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);

    const attempt = this.attemptsRepository.create({
      userId,
      method,
      secretHash,
      attemptsCount: 0,
      expiresAt,
      lastSentAt: now,
      consumedAt: null,
    });

    const newAttempt = await this.attemptsRepository.save(attempt);
    return { newAttempt, rawSecret };
  }

  private isUniqueViolationError(error: unknown): boolean {
    if (error instanceof QueryFailedError) {
      const driverError = error.driverError as { code?: string } | undefined;
      return driverError?.code === '23505';
    }
    return false;
  }

  private async grantDefaultRole(userId: string): Promise<void> {
    await this.moduleRef
      .get(RbacAssignmentService, { strict: false })
      .assignDefaultUserRole(userId);
  }
}
