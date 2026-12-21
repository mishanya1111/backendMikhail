import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, QueryFailedError, Repository } from 'typeorm';
import { Transactional } from 'typeorm-transactional';

import { AuthAuditService } from '../auth/auth-audit.service';
import { User } from '../users/entities/user.entity';
import {
  RbacGrant,
  RbacGrantAction,
  RbacPermission,
  RbacPermissionAction,
  RbacPolicyState,
  RbacRole,
  UserRole,
} from './entities/rbac.entity';

export interface RoleView {
  id: string;
  name: string;
  description: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface PermissionView extends RoleView {
  actions: string[];
}

export interface GrantView {
  id: string;
  roleId: string;
  permissionId: string;
  allActions: boolean;
  actions: string[];
  createdAt: Date;
  updatedAt: Date;
}

@Injectable()
export class RbacAdminService {
  constructor(
    @InjectRepository(RbacRole)
    private readonly roles: Repository<RbacRole>,
    @InjectRepository(RbacPermission)
    private readonly permissions: Repository<RbacPermission>,
    @InjectRepository(RbacPermissionAction)
    private readonly permissionActions: Repository<RbacPermissionAction>,
    @InjectRepository(RbacGrant)
    private readonly grants: Repository<RbacGrant>,
    @InjectRepository(RbacGrantAction)
    private readonly grantActions: Repository<RbacGrantAction>,
    @InjectRepository(UserRole)
    private readonly userRoles: Repository<UserRole>,
    @InjectRepository(RbacPolicyState)
    private readonly policy: Repository<RbacPolicyState>,
    @InjectRepository(User)
    private readonly users: Repository<User>,
    private readonly audit: AuthAuditService,
  ) {}

  async listRoles(): Promise<RoleView[]> {
    const rows = await this.roles.find({ order: { name: 'ASC' } });
    return rows.map((row) => this.toRole(row));
  }

  @Transactional()
  async createRole(
    actorUserId: string,
    input: { name: string; description?: string | null },
  ): Promise<RoleView> {
    try {
      const role = await this.roles.save(
        this.roles.create({
          name: input.name,
          description: input.description ?? null,
        }),
      );
      const version = await this.finishChange();
      this.auditChange(
        'rbac_role_created',
        actorUserId,
        'role',
        role.id,
        version,
      );
      return this.toRole(role);
    } catch (error) {
      this.rethrowConflict(error, 'Role name already exists');
    }
  }

  @Transactional()
  async replaceRole(
    actorUserId: string,
    roleId: string,
    input: { name: string; description?: string | null },
  ): Promise<RoleView> {
    const role = await this.roles.findOne({ where: { id: roleId } });
    if (!role) {
      throw new NotFoundException('Role not found');
    }
    role.name = input.name;
    role.description = input.description ?? null;
    try {
      const saved = await this.roles.save(role);
      const version = await this.finishChange();
      this.auditChange(
        'rbac_role_replaced',
        actorUserId,
        'role',
        roleId,
        version,
      );
      return this.toRole(saved);
    } catch (error) {
      this.rethrowConflict(error, 'Role name already exists');
    }
  }

  @Transactional()
  async deleteRole(actorUserId: string, roleId: string): Promise<void> {
    const role = await this.roles.findOne({ where: { id: roleId } });
    if (!role) {
      throw new NotFoundException('Role not found');
    }
    const grants = await this.grants.count({ where: { roleId } });
    const holders = await this.userRoles.count({ where: { roleId } });
    if (grants > 0 || holders > 0) {
      throw new ConflictException('Role is in use');
    }
    await this.roles.delete({ id: roleId });
    const version = await this.finishChange();
    this.auditChange('rbac_role_deleted', actorUserId, 'role', roleId, version);
  }

  async listPermissions(): Promise<PermissionView[]> {
    const rows = await this.permissions.find({ order: { name: 'ASC' } });
    return Promise.all(rows.map((row) => this.toPermission(row)));
  }

  @Transactional()
  async createPermission(
    actorUserId: string,
    input: { name: string; description?: string | null; actions: string[] },
  ): Promise<PermissionView> {
    try {
      const permission = await this.permissions.save(
        this.permissions.create({
          name: input.name,
          description: input.description ?? null,
        }),
      );
      await this.replacePermissionActions(permission.id, input.actions);
      const version = await this.finishChange();
      this.auditChange(
        'rbac_permission_created',
        actorUserId,
        'permission',
        permission.id,
        version,
      );
      return this.toPermission(permission);
    } catch (error) {
      this.rethrowConflict(error, 'Permission name already exists');
    }
  }

  @Transactional()
  async replacePermission(
    actorUserId: string,
    permissionId: string,
    input: { name: string; description?: string | null; actions: string[] },
  ): Promise<PermissionView> {
    const permission = await this.permissions.findOne({
      where: { id: permissionId },
    });
    if (!permission) {
      throw new NotFoundException('Permission not found');
    }
    await this.assertRemovedActionsAreFree(permissionId, input.actions);
    permission.name = input.name;
    permission.description = input.description ?? null;
    try {
      const saved = await this.permissions.save(permission);
      await this.replacePermissionActions(permissionId, input.actions);
      const version = await this.finishChange();
      this.auditChange(
        'rbac_permission_replaced',
        actorUserId,
        'permission',
        permissionId,
        version,
      );
      return this.toPermission(saved);
    } catch (error) {
      this.rethrowConflict(error, 'Permission name already exists');
    }
  }

  @Transactional()
  async deletePermission(
    actorUserId: string,
    permissionId: string,
  ): Promise<void> {
    const permission = await this.permissions.findOne({
      where: { id: permissionId },
    });
    if (!permission) {
      throw new NotFoundException('Permission not found');
    }
    const used = await this.grants.count({ where: { permissionId } });
    if (used > 0) {
      throw new ConflictException('Permission is in use');
    }
    await this.permissions.delete({ id: permissionId });
    const version = await this.finishChange();
    this.auditChange(
      'rbac_permission_deleted',
      actorUserId,
      'permission',
      permissionId,
      version,
    );
  }

  async listGrants(): Promise<GrantView[]> {
    const rows = await this.grants.find({ order: { createdAt: 'ASC' } });
    return Promise.all(rows.map((row) => this.toGrant(row)));
  }

  @Transactional()
  async createGrant(
    actorUserId: string,
    input: { roleId: string; permissionId: string; actions?: string[] },
  ): Promise<GrantView> {
    await this.requireRole(input.roleId);
    await this.requirePermission(input.permissionId);
    const allActions = !input.actions || input.actions.length === 0;
    if (!allActions) {
      await this.assertActionsBelong(input.permissionId, input.actions ?? []);
    }
    try {
      const grant = await this.grants.save(
        this.grants.create({
          roleId: input.roleId,
          permissionId: input.permissionId,
          allActions,
        }),
      );
      if (!allActions) {
        await this.replaceGrantActions(grant.id, input.actions ?? []);
      }
      const version = await this.finishChange();
      this.auditChange(
        'rbac_grant_created',
        actorUserId,
        'grant',
        grant.id,
        version,
      );
      return this.toGrant(grant);
    } catch (error) {
      this.rethrowConflict(error, 'Grant already exists');
    }
  }

  @Transactional()
  async replaceGrant(
    actorUserId: string,
    grantId: string,
    input: { roleId: string; permissionId: string; actions?: string[] },
  ): Promise<GrantView> {
    const grant = await this.grants.findOne({ where: { id: grantId } });
    if (!grant) {
      throw new NotFoundException('Grant not found');
    }
    await this.requireRole(input.roleId);
    await this.requirePermission(input.permissionId);
    const allActions = !input.actions || input.actions.length === 0;
    if (!allActions) {
      await this.assertActionsBelong(input.permissionId, input.actions ?? []);
    }
    grant.roleId = input.roleId;
    grant.permissionId = input.permissionId;
    grant.allActions = allActions;
    try {
      const saved = await this.grants.save(grant);
      await this.grantActions.delete({ grantId });
      if (!allActions) {
        await this.replaceGrantActions(grantId, input.actions ?? []);
      }
      const version = await this.finishChange();
      this.auditChange(
        'rbac_grant_replaced',
        actorUserId,
        'grant',
        grantId,
        version,
      );
      return this.toGrant(saved);
    } catch (error) {
      this.rethrowConflict(error, 'Grant already exists');
    }
  }

  @Transactional()
  async deleteGrant(actorUserId: string, grantId: string): Promise<void> {
    const grant = await this.grants.findOne({ where: { id: grantId } });
    if (!grant) {
      throw new NotFoundException('Grant not found');
    }
    await this.grants.delete({ id: grantId });
    const version = await this.finishChange();
    this.auditChange(
      'rbac_grant_deleted',
      actorUserId,
      'grant',
      grantId,
      version,
    );
  }

  async listUserRoles(
    userId: string,
  ): Promise<{ userId: string; roleIds: string[] }> {
    await this.requireUser(userId);
    const rows = await this.userRoles.find({ where: { userId } });
    return { userId, roleIds: rows.map((row) => row.roleId) };
  }

  @Transactional()
  async replaceUserRoles(
    actorUserId: string,
    userId: string,
    roleIds: string[],
  ): Promise<{ userId: string; roleIds: string[] }> {
    await this.requireUser(userId);
    if (roleIds.length > 0) {
      const found = await this.roles.find({ where: { id: In(roleIds) } });
      if (found.length !== roleIds.length) {
        throw new NotFoundException('Role not found');
      }
    }
    await this.userRoles.delete({ userId });
    if (roleIds.length > 0) {
      await this.userRoles.insert(
        roleIds.map((roleId) => ({ userId, roleId })),
      );
    }
    const version = await this.finishChange();
    this.auditChange(
      'rbac_user_roles_replaced',
      actorUserId,
      'user',
      userId,
      version,
    );
    return { userId, roleIds };
  }

  private async finishChange(): Promise<number> {
    await this.assertManagerRemains();
    await this.policy.increment({ id: 1 }, 'version', 1);
    const state = await this.policy.findOneByOrFail({ id: 1 });
    return state.version;
  }

  private async assertManagerRemains(): Promise<void> {
    const rows = await this.policy.manager.query<{ count: string }[]>(
      `SELECT COUNT(DISTINCT ur."user_id")::text AS count
       FROM "user_roles" ur
       JOIN "rbac_grants" g ON g."role_id" = ur."role_id"
       JOIN "rbac_permissions" p ON p."id" = g."permission_id" AND p."name" = 'rbac'
       LEFT JOIN "rbac_grant_actions" ga
         ON ga."grant_id" = g."id" AND ga."action" = 'manage'
       WHERE g."all_actions" = true OR ga."action" IS NOT NULL`,
    );
    if (Number(rows[0]?.count ?? 0) < 1) {
      throw new ConflictException('RBAC would have no administrator');
    }
  }

  private async assertRemovedActionsAreFree(
    permissionId: string,
    nextActions: string[],
  ): Promise<void> {
    const current = await this.permissionActions.find({
      where: { permissionId },
    });
    const next = new Set(nextActions);
    const removed = current
      .map((row) => row.action)
      .filter((action) => !next.has(action));
    if (removed.length === 0) {
      return;
    }
    const used = await this.grantActions
      .createQueryBuilder('ga')
      .innerJoin('ga.grant', 'grant')
      .where('grant.permissionId = :permissionId', { permissionId })
      .andWhere('ga.action IN (:...removed)', { removed })
      .getCount();
    if (used > 0) {
      throw new ConflictException('Action is used by a grant');
    }
  }

  private async assertActionsBelong(
    permissionId: string,
    actions: string[],
  ): Promise<void> {
    const rows = await this.permissionActions.find({ where: { permissionId } });
    const allowed = new Set(rows.map((row) => row.action));
    if (actions.some((action) => !allowed.has(action))) {
      throw new BadRequestException('Action does not belong to the permission');
    }
  }

  private async replacePermissionActions(
    permissionId: string,
    actions: string[],
  ): Promise<void> {
    await this.permissionActions.delete({ permissionId });
    await this.permissionActions.insert(
      actions.map((action) => ({ permissionId, action })),
    );
  }

  private async replaceGrantActions(
    grantId: string,
    actions: string[],
  ): Promise<void> {
    await this.grantActions.insert(
      actions.map((action) => ({ grantId, action })),
    );
  }

  private async requireRole(roleId: string): Promise<void> {
    const role = await this.roles.findOne({ where: { id: roleId } });
    if (!role) {
      throw new NotFoundException('Role not found');
    }
  }

  private async requirePermission(permissionId: string): Promise<void> {
    const permission = await this.permissions.findOne({
      where: { id: permissionId },
    });
    if (!permission) {
      throw new NotFoundException('Permission not found');
    }
  }

  private async requireUser(userId: string): Promise<void> {
    const user = await this.users.findOne({ where: { id: userId } });
    if (!user) {
      throw new NotFoundException('User not found');
    }
  }

  private async toPermission(row: RbacPermission): Promise<PermissionView> {
    const actions = await this.permissionActions.find({
      where: { permissionId: row.id },
      order: { action: 'ASC' },
    });
    return {
      ...this.toRole(row),
      actions: actions.map((item) => item.action),
    };
  }

  private async toGrant(row: RbacGrant): Promise<GrantView> {
    const actions = row.allActions
      ? []
      : (
          await this.grantActions.find({
            where: { grantId: row.id },
            order: { action: 'ASC' },
          })
        ).map((item) => item.action);
    return {
      id: row.id,
      roleId: row.roleId,
      permissionId: row.permissionId,
      allActions: row.allActions,
      actions,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    };
  }

  private toRole(row: RbacRole | RbacPermission): RoleView {
    return {
      id: row.id,
      name: row.name,
      description: row.description,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    };
  }

  private auditChange(
    event: string,
    actorUserId: string,
    entityType: string,
    entityId: string,
    version: number,
  ): void {
    this.audit.log({
      event,
      result: 'changed',
      userId: actorUserId,
      entityType,
      entityId,
      policyVersion: String(version),
    });
  }

  private rethrowConflict(error: unknown, message: string): never {
    if (error instanceof QueryFailedError) {
      const code = (error.driverError as { code?: string } | undefined)?.code;
      if (code === '23505') {
        throw new ConflictException(message);
      }
    }
    throw error;
  }
}
