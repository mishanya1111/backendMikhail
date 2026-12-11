import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { User } from '../../users/entities/user.entity';

export enum LoginChallengeMethod {
  OTP = 'otp',
  MAGIC_LINK = 'magic_link',
}

export enum LoginAttemptCloseReason {
  REPLACED = 'replaced',
  CONFIRMED = 'confirmed',
  ATTEMPTS_EXHAUSTED = 'attempts_exhausted',
  USER_INACTIVE = 'user_inactive',
}

@Entity('login_attempts')
@Index('UQ_login_attempts_open_user', ['userId'], {
  unique: true,
  where: '"consumed_at" IS NULL',
})
export class LoginAttempt {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'user_id', type: 'uuid' })
  userId: string;

  @ManyToOne(() => User, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'user_id' })
  user: User;

  @Column({
    type: 'enum',
    enum: LoginChallengeMethod,
    enumName: 'login_attempts_method_enum',
  })
  method: LoginChallengeMethod;

  @Column({ name: 'secret_hash', type: 'varchar', length: 128 })
  secretHash: string;

  @Column({ type: 'int', default: 0 })
  attempts: number;

  @Column({ name: 'last_sent_at', type: 'timestamptz' })
  lastSentAt: Date;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt: Date | null;

  @Column({
    name: 'consumed_reason',
    type: 'enum',
    enum: LoginAttemptCloseReason,
    enumName: 'login_attempts_consumed_reason_enum',
    nullable: true,
  })
  consumedReason: LoginAttemptCloseReason | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;
}
