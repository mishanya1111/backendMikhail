import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Res,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import type { FastifyReply } from 'fastify';

import { ConfigService } from '../../core/config/config.service';
import { AuthService } from './auth.service';
import { ConfirmRegistrationDto } from './dto/confirm-registration.dto';
import { RegisterDto } from './dto/register.dto';
import { ResendConfirmationDto } from './dto/resend-confirmation.dto';

@Controller('auth')
@UseGuards(ThrottlerGuard)
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly configService: ConfigService,
  ) {}

  @Post('register')
  @Throttle({
    default: {
      limit: () => {
        return Number(process.env.THROTTLE_REGISTER_LIMIT) || 5;
      },
      ttl: () => {
        return Number(process.env.THROTTLE_REGISTER_TTL) || 60000;
      },
    },
  })
  async register(
    @Body() dto: RegisterDto,
    @Res({ passthrough: true }) reply: FastifyReply,
  ) {
    const result = await this.authService.register(dto);

    if ('confirmationRequired' in result && result.confirmationRequired) {
      reply.code(HttpStatus.ACCEPTED);
    } else {
      reply.code(HttpStatus.CREATED);
    }

    return result;
  }

  @Post('register/confirm')
  @HttpCode(HttpStatus.OK)
  async confirm(@Body() dto: ConfirmRegistrationDto) {
    return this.authService.confirmRegistration(dto);
  }

  @Post('register/resend')
  @HttpCode(HttpStatus.ACCEPTED)
  @Throttle({
    default: {
      limit: 3,
      ttl: 60000,
    },
  })
  async resend(@Body() dto: ResendConfirmationDto) {
    return this.authService.resendConfirmation(dto);
  }
}
