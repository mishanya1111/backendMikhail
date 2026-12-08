import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';

import { UsersModule } from '../users/users.module';
import { AuthController } from './auth.controller';
import { AuthCryptoService } from './auth-crypto.service';
import { AuthService } from './auth.service';
import { RegistrationAttempt } from './entities/registration-attempt.entity';
import { MailService } from './mail.service';

@Module({
  imports: [TypeOrmModule.forFeature([RegistrationAttempt]), UsersModule],
  controllers: [AuthController],
  providers: [AuthService, AuthCryptoService, MailService],
  exports: [AuthService, AuthCryptoService],
})
export class AuthModule {}
