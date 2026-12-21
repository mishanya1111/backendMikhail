import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { SkipThrottle, Throttle, ThrottlerGuard } from '@nestjs/throttler';
import type { FastifyReply, FastifyRequest } from 'fastify';

import { AuthRateLimitFilter } from './auth-rate-limit.filter';
import { cookieSameSite, readCookie } from './auth-cookies';
import {
  LOGIN_IP_LIMIT,
  LOGIN_IP_TTL_MS,
  REFRESH_COOKIE,
} from './auth.constants';
import { AuthService } from './auth.service';
import { ConfirmLoginDto } from './dto/confirm-login.dto';
import { ConfirmRegistrationDto } from './dto/confirm-registration.dto';
import { LoginDto } from './dto/login.dto';
import { RegisterDto } from './dto/register.dto';
import { ResendLoginDto } from './dto/resend-login.dto';
import { ResendConfirmationDto } from './dto/resend-confirmation.dto';
import { CsrfGuard } from './csrf.guard';
import { LoginService } from './login.service';
import { SessionService } from './session.service';

import { Public } from '../authorization/operation.declaration';

@Controller('auth')
@Public()
@UseGuards(CsrfGuard, ThrottlerGuard)
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly loginService: LoginService,
    private readonly sessionService: SessionService,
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

  @Post('login')
  @UseFilters(AuthRateLimitFilter)
  @Throttle({
    default: { limit: LOGIN_IP_LIMIT, ttl: LOGIN_IP_TTL_MS },
  })
  async login(
    @Body() dto: LoginDto,
    @Req() req: FastifyRequest,
    @Res() reply: FastifyReply,
  ) {
    const result = await this.loginService.login(dto, this.context(req, reply));
    if (result.kind === 'challenge') {
      return reply.code(HttpStatus.ACCEPTED).send(result.body);
    }
    return reply.code(HttpStatus.NO_CONTENT).send();
  }

  @Post('login/confirm')
  @SkipThrottle()
  async confirmLogin(
    @Body() dto: ConfirmLoginDto,
    @Req() req: FastifyRequest,
    @Res() reply: FastifyReply,
  ) {
    await this.loginService.confirm(dto, this.context(req, reply));
    return reply.code(HttpStatus.NO_CONTENT).send();
  }

  @Post('login/resend')
  @SkipThrottle()
  async resendLogin(
    @Body() dto: ResendLoginDto,
    @Req() req: FastifyRequest,
    @Res() reply: FastifyReply,
  ) {
    const body = await this.loginService.resend(dto, this.context(req, reply));
    return reply.code(HttpStatus.ACCEPTED).send(body);
  }

  @Post('refresh')
  @UseFilters(AuthRateLimitFilter)
  @Throttle({
    default: { limit: LOGIN_IP_LIMIT, ttl: LOGIN_IP_TTL_MS },
  })
  async refresh(@Req() req: FastifyRequest, @Res() reply: FastifyReply) {
    await this.sessionService.refresh(
      readCookie(req.cookies, REFRESH_COOKIE),
      this.context(req, reply),
    );
    return reply.code(HttpStatus.NO_CONTENT).send();
  }

  @Post('logout')
  @SkipThrottle()
  async logout(@Req() req: FastifyRequest, @Res() reply: FastifyReply) {
    this.sessionService.logout(this.context(req, reply));
    return reply.code(HttpStatus.NO_CONTENT).send();
  }

  private context(req: FastifyRequest, reply: FastifyReply) {
    return {
      requestId: String(req.id),
      ip: req.ip || 'unknown',
      reply,
      sameSite: cookieSameSite(req),
    };
  }
}
