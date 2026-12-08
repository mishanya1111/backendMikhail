import { IsString, IsUUID, Matches, ValidateIf } from 'class-validator';

export class ConfirmRegistrationDto {
  @ValidateIf((o: ConfirmRegistrationDto) => !o.token)
  @IsUUID('4', { message: 'attemptId must be a valid UUID' })
  attemptId?: string;

  @ValidateIf((o: ConfirmRegistrationDto) => !o.token)
  @IsString({ message: 'code must be a string' })
  @Matches(/^\d{6}$/, { message: 'code must consist of exactly 6 digits' })
  code?: string;

  @ValidateIf((o: ConfirmRegistrationDto) => !o.attemptId && !o.code)
  @IsString({ message: 'token must be a string' })
  @Matches(/^[0-9a-f]{64}$/i, {
    message: 'token must be a 64-character hex string',
  })
  token?: string;
}
