import {
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';

import { ConfigService } from '../../core/config/config.service';
import { ConfirmationMethod } from './entities/registration-attempt.entity';

export interface SendConfirmationEmailParams {
  to: string;
  method: ConfirmationMethod;
  secret: string;
  expiresInSeconds: number;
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

      // В аудит-лог пишем только сам факт отправки, без секрета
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
