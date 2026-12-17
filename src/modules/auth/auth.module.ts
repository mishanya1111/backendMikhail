import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { MailModule } from '../../core/mail/mail.module';
import { UsersModule } from '../users/users.module';
import { AccessAuthGuard } from './access-auth.guard';
import { AuthController } from './auth.controller';
import { AuthCryptoService } from './auth-crypto.service';
import { AuthAuditService } from './auth-audit.service';
import { AuthRateLimitFilter } from './auth-rate-limit.filter';
import { AuthService } from './auth.service';
import { AuthTokenService } from './auth-token.service';
import { CsrfGuard } from './csrf.guard';
import { LoginAttempt } from './entities/login-attempt.entity';
import { RegistrationAttempt } from './entities/registration-attempt.entity';
import { LoginFailureLimitService } from './login-failure-limit.service';
import { LoginService } from './login.service';
import { SessionService } from './session.service';

@Module({
  imports: [
    TypeOrmModule.forFeature([RegistrationAttempt, LoginAttempt]),
    UsersModule,
    MailModule,
  ],
  controllers: [AuthController],
  providers: [
    AuthService,
    AuthCryptoService,
    AuthTokenService,
    AuthAuditService,
    LoginFailureLimitService,
    LoginService,
    SessionService,
    CsrfGuard,
    AccessAuthGuard,
    AuthRateLimitFilter,
  ],
  exports: [
    AuthService,
    AuthCryptoService,
    AccessAuthGuard,
    AuthTokenService,
    AuthAuditService,
    UsersModule,
  ],
})
export class AuthModule {}
