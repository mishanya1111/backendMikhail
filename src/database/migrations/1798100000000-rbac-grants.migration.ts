import { MigrationInterface, QueryRunner } from 'typeorm';

const USER_ROLE = '11111111-1111-4111-8111-111111111111';
const ADMIN_ROLE = '22222222-2222-4222-8222-222222222222';
const USERS_PERMISSION = '33333333-3333-4333-8333-333333333333';

export class Migration1798100000000 implements MigrationInterface {
  name = 'Migration1798100000000';

  /** Переводит назначения на all_actions и переименовывает таблицы политики. */
  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "rbac_roles" ADD "description" character varying(500)`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_roles" ADD "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_roles" ADD "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_permissions" ADD "description" character varying(500)`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_permissions" ADD "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_permissions" ADD "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()`,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_permission_actions" ("permission_id" uuid NOT NULL, "action" character varying(64) NOT NULL, CONSTRAINT "PK_rbac_permission_actions" PRIMARY KEY ("permission_id", "action"))`,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_grants" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "role_id" uuid NOT NULL, "permission_id" uuid NOT NULL, "all_actions" boolean NOT NULL, "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "PK_rbac_grants" PRIMARY KEY ("id"), CONSTRAINT "UQ_rbac_grants_role_permission" UNIQUE ("role_id", "permission_id"))`,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_grant_actions" ("grant_id" uuid NOT NULL, "action" character varying(64) NOT NULL, CONSTRAINT "PK_rbac_grant_actions" PRIMARY KEY ("grant_id", "action"))`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_permission_actions" ADD CONSTRAINT "FK_rbac_permission_actions_permission" FOREIGN KEY ("permission_id") REFERENCES "rbac_permissions"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_grants" ADD CONSTRAINT "FK_rbac_grants_role" FOREIGN KEY ("role_id") REFERENCES "rbac_roles"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_grants" ADD CONSTRAINT "FK_rbac_grants_permission" FOREIGN KEY ("permission_id") REFERENCES "rbac_permissions"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_grant_actions" ADD CONSTRAINT "FK_rbac_grant_actions_grant" FOREIGN KEY ("grant_id") REFERENCES "rbac_grants"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_permission_actions" ("permission_id", "action")
       SELECT DISTINCT "permission_id", "action" FROM "rbac_role_grants"`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_permission_actions" ("permission_id", "action")
       SELECT '${USERS_PERMISSION}', action FROM (VALUES ('read'), ('read_any'), ('update'), ('update_any'), ('delete'), ('delete_any'), ('list')) AS required(action)
       ON CONFLICT DO NOTHING`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_grants" ("role_id", "permission_id", "all_actions")
       SELECT DISTINCT "role_id", "permission_id", ("role_id" = '${ADMIN_ROLE}')
       FROM "rbac_role_grants"`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_grant_actions" ("grant_id", "action")
       SELECT g."id", old."action"
       FROM "rbac_grants" g
       JOIN "rbac_role_grants" old
         ON old."role_id" = g."role_id" AND old."permission_id" = g."permission_id"
       WHERE g."all_actions" = false`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_grant_actions" ("grant_id", "action")
       SELECT g."id", required.action
       FROM "rbac_grants" g
       JOIN (VALUES ('read'), ('update'), ('delete')) AS required(action) ON true
       WHERE g."role_id" = '${USER_ROLE}'
         AND g."permission_id" = '${USERS_PERMISSION}'
         AND g."all_actions" = false
       ON CONFLICT DO NOTHING`,
    );
    await queryRunner.query(`DROP TABLE "rbac_role_grants"`);
    await queryRunner.query(
      `ALTER TABLE "rbac_assignments" RENAME TO "user_roles"`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_policy" RENAME TO "rbac_policy_state"`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_user_roles_user" ON "user_roles" ("user_id")`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_rbac_grants_role" ON "rbac_grants" ("role_id")`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`DROP INDEX "public"."IDX_rbac_grants_role"`);
    await queryRunner.query(`DROP INDEX "public"."IDX_user_roles_user"`);
    await queryRunner.query(
      `ALTER TABLE "rbac_policy_state" RENAME TO "rbac_policy"`,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" RENAME TO "rbac_assignments"`,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_role_grants" ("role_id" uuid NOT NULL, "permission_id" uuid NOT NULL, "action" character varying(64) NOT NULL, CONSTRAINT "PK_rbac_role_grants" PRIMARY KEY ("role_id", "permission_id", "action"))`,
    );
    await queryRunner.query(`DROP TABLE "rbac_grant_actions"`);
    await queryRunner.query(`DROP TABLE "rbac_grants"`);
    await queryRunner.query(`DROP TABLE "rbac_permission_actions"`);
    await queryRunner.query(
      `ALTER TABLE "rbac_roles" DROP COLUMN "updated_at"`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_roles" DROP COLUMN "created_at"`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_roles" DROP COLUMN "description"`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_permissions" DROP COLUMN "updated_at"`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_permissions" DROP COLUMN "created_at"`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_permissions" DROP COLUMN "description"`,
    );
  }
}
