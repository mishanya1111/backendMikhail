import {
  Column,
  Entity,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { User } from '../../users/entities/user.entity';

@Entity('rbac_policy')
export class RbacPolicy {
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
}

@Entity('rbac_permissions')
export class RbacPermission {
  @PrimaryGeneratedColumn('uuid')
  id: string;

  @Column({ type: 'varchar', length: 64, unique: true })
  name: string;
}

@Entity('rbac_role_grants')
export class RbacRoleGrant {
  @PrimaryColumn({ name: 'role_id', type: 'uuid' })
  roleId: string;

  @PrimaryColumn({ name: 'permission_id', type: 'uuid' })
  permissionId: string;

  @PrimaryColumn({ type: 'varchar', length: 64 })
  action: string;

  @ManyToOne(() => RbacRole, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'role_id' })
  role: RbacRole;

  @ManyToOne(() => RbacPermission, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'permission_id' })
  permission: RbacPermission;
}

@Entity('rbac_assignments')
export class RbacAssignment {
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

@Entity('user_deletion_receipts')
export class UserDeletionReceipt {
  @PrimaryColumn({ name: 'user_id', type: 'uuid' })
  userId: string;

  @Column({ name: 'secret_hash', type: 'varchar', length: 128 })
  secretHash: string;

  @ManyToOne(() => User, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'user_id' })
  user: User;
}
