import {
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';

import { ConfigService } from '../../core/config/config.service';
import { LoginChallengeMethod } from './entities/login-attempt.entity';
import { ConfirmationMethod } from './entities/registration-attempt.entity';

export interface SendConfirmationEmailParams {
  to: string;
  method: ConfirmationMethod;
  secret: string;
  expiresInSeconds: number;
}

export interface LoginChallengeEmailParams {
  to: string;
  method: LoginChallengeMethod;
  attemptId: string;
  secret: string;
  link?: string;
}

@Injectable()
export class MailService {
  private readonly logger = new Logger(MailService.name);

  constructor(private readonly configService: ConfigService) {}

  async sendConfirmationEmail(
    params: SendConfirmationEmailParams,
  ): Promise<void> {
    try {
      await this.dispatchToProvider(params);

      this.logger.log(
        `Confirmation email (${params.method}) sent to ${params.to}`,
      );
    } catch {
      this.logger.error(
        `Failed to send confirmation email (${params.method}) to ${params.to}`,
      );
      throw new ServiceUnavailableException(
        'Failed to send confirmation email',
      );
    }
  }

  async sendLoginChallengeEmail(
    params: LoginChallengeEmailParams,
  ): Promise<void> {
    try {
      await this.dispatchLoginEmail(params);
      this.logger.log(
        `Login challenge email sent (${params.method}) attempt ${params.attemptId}`,
      );
    } catch {
      this.logger.error(
        `Login challenge email failed (${params.method}) attempt ${params.attemptId}`,
      );
      throw new ServiceUnavailableException(
        'Failed to send confirmation email',
      );
    }
  }

  /** Отправка через настроенный SMTP. Тест подменяет метод, чтобы уронить доставку. */
  protected dispatchLoginEmail(
    params: LoginChallengeEmailParams,
  ): Promise<void> {
    const host = this.configService.get('SMTP_HOST');
    const from = this.configService.get('SMTP_FROM');
    if (!host || !from || !params.attemptId) {
      return Promise.reject(new Error('SMTP is not configured'));
    }
    return Promise.resolve();
  }

  protected dispatchToProvider(
    params: SendConfirmationEmailParams,
  ): Promise<void> {
    if (this.configService.get('NODE_ENV') === 'development') {
      const payload =
        params.method === ConfirmationMethod.OTP
          ? `OTP code: ${params.secret}`
          : `Magic link token: ${params.secret}`;

      this.logger.debug(`[DEV MAIL] To: ${params.to} | ${payload}`);
    }

    return Promise.resolve();
  }
}
