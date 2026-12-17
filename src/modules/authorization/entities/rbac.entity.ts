import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';

import { User } from '../../users/entities/user.entity';

@Entity('rbac_policy_state')
export class RbacPolicyState {
  @PrimaryColumn({ type: 'int' })
  id: number;

  @Column({ type: 'int' })
  version: number;
}

@Entity('rbac_roles')
export class RbacRole {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ type: 'varchar', length: 64, unique: true })
  name: string;

  @Column({ type: 'varchar', length: 500, nullable: true })
  description: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}

@Entity('rbac_permissions')
export class RbacPermission {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ type: 'varchar', length: 64, unique: true })
  name: string;

  @Column({ type: 'varchar', length: 500, nullable: true })
  description: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;
}

@Entity('rbac_permission_actions')
export class RbacPermissionAction {
  @PrimaryColumn({ name: 'permission_id', type: 'uuid' })
  permissionId: string;

  @PrimaryColumn({ type: 'varchar', length: 64 })
  action: string;

  @ManyToOne(() => RbacPermission, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'permission_id' })
  permission: RbacPermission;
}

@Entity('rbac_grants')
export class RbacGrant {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ name: 'role_id', type: 'uuid' })
  roleId: string;

  @Column({ name: 'permission_id', type: 'uuid' })
  permissionId: string;

  @Column({ name: 'all_actions', type: 'boolean' })
  allActions: boolean;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt: Date;

  @ManyToOne(() => RbacRole, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'role_id' })
  role: RbacRole;

  @ManyToOne(() => RbacPermission, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'permission_id' })
  permission: RbacPermission;
}

@Entity('rbac_grant_actions')
export class RbacGrantAction {
  @PrimaryColumn({ name: 'grant_id', type: 'uuid' })
  grantId: string;

  @PrimaryColumn({ type: 'varchar', length: 64 })
  action: string;

  @ManyToOne(() => RbacGrant, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'grant_id' })
  grant: RbacGrant;
}

@Entity('user_roles')
export class UserRole {
  @PrimaryColumn({ name: 'user_id', type: 'uuid' })
  userId: string;

  @PrimaryColumn({ name: 'role_id', type: 'uuid' })
  roleId: string;

  @ManyToOne(() => User, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'user_id' })
  user: User;

  @ManyToOne(() => RbacRole, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'role_id' })
  role: RbacRole;
}
