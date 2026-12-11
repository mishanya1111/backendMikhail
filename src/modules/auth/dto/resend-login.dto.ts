import { IsUUID } from 'class-validator';

export class ResendLoginDto {
  @IsUUID('4', { message: 'attemptId must be a valid UUID' })
  attemptId: string;
}
