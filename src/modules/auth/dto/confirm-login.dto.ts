import {
  IsString,
  IsUUID,
  Matches,
  ValidateBy,
  ValidateIf,
  ValidationArguments,
} from 'class-validator';

const MAGIC_TOKEN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}$/i;

export class ConfirmLoginDto {
  @ValidateBy({
    name: 'exclusiveConfirm',
    validator: {
      validate(_value: unknown, args?: ValidationArguments): boolean {
        const dto = args?.object as ConfirmLoginDto;
        const hasToken = dto.token !== undefined;
        const hasOtp = dto.attemptId !== undefined || dto.code !== undefined;
        return hasToken !== hasOtp;
      },
      defaultMessage: () =>
        'Provide either an OTP attemptId and code or a magic-link token',
    },
  })
  exclusive?: unknown;

  @ValidateIf((dto: ConfirmLoginDto) => dto.token === undefined)
  @IsUUID('4', { message: 'attemptId must be a valid UUID' })
  attemptId?: string;

  @ValidateIf((dto: ConfirmLoginDto) => dto.token === undefined)
  @IsString({ message: 'code must be a string' })
  @Matches(/^\d{6}$/, { message: 'code must consist of exactly 6 digits' })
  code?: string;

  @ValidateIf(
    (dto: ConfirmLoginDto) =>
      dto.attemptId === undefined && dto.code === undefined,
  )
  @IsString({ message: 'token must be a string' })
  @Matches(MAGIC_TOKEN, {
    message: 'token must be attemptId.secret',
  })
  token?: string;
}
