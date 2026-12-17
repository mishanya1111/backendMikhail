import { MigrationInterface, QueryRunner } from 'typeorm';

export class Migration1798000000000 implements MigrationInterface {
  name = 'Migration1798000000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE TABLE "rbac_policy" ("id" integer NOT NULL, "version" integer NOT NULL, CONSTRAINT "PK_rbac_policy" PRIMARY KEY ("id"), CONSTRAINT "CHK_rbac_policy_singleton" CHECK ("id" = 1))`,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_roles" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "name" character varying(64) NOT NULL, CONSTRAINT "PK_rbac_roles" PRIMARY KEY ("id"), CONSTRAINT "UQ_rbac_roles_name" UNIQUE ("name"))`,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_permissions" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "name" character varying(64) NOT NULL, CONSTRAINT "PK_rbac_permissions" PRIMARY KEY ("id"), CONSTRAINT "UQ_rbac_permissions_name" UNIQUE ("name"))`,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_role_grants" ("role_id" uuid NOT NULL, "permission_id" uuid NOT NULL, "action" character varying(64) NOT NULL, CONSTRAINT "PK_rbac_role_grants" PRIMARY KEY ("role_id", "permission_id", "action"))`,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_assignments" ("user_id" uuid NOT NULL, "role_id" uuid NOT NULL, CONSTRAINT "PK_rbac_assignments" PRIMARY KEY ("user_id", "role_id"))`,
    );
    await queryRunner.query(
      `CREATE TABLE "user_deletion_receipts" ("user_id" uuid NOT NULL, "secret_hash" character varying(128) NOT NULL, CONSTRAINT "PK_user_deletion_receipts" PRIMARY KEY ("user_id"))`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_role_grants" ADD CONSTRAINT "FK_rbac_role_grants_role" FOREIGN KEY ("role_id") REFERENCES "rbac_roles"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_role_grants" ADD CONSTRAINT "FK_rbac_role_grants_permission" FOREIGN KEY ("permission_id") REFERENCES "rbac_permissions"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_assignments" ADD CONSTRAINT "FK_rbac_assignments_user" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `ALTER TABLE "rbac_assignments" ADD CONSTRAINT "FK_rbac_assignments_role" FOREIGN KEY ("role_id") REFERENCES "rbac_roles"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `ALTER TABLE "user_deletion_receipts" ADD CONSTRAINT "FK_user_deletion_receipts_user" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_policy" ("id", "version") VALUES (1, 1)`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_roles" ("id", "name") VALUES ('11111111-1111-4111-8111-111111111111', 'user'), ('22222222-2222-4222-8222-222222222222', 'admin')`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_permissions" ("id", "name") VALUES ('33333333-3333-4333-8333-333333333333', 'users'), ('44444444-4444-4444-8444-444444444444', 'rbac')`,
    );
    await queryRunner.query(
      `INSERT INTO "rbac_role_grants" ("role_id", "permission_id", "action") VALUES
        ('11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333333', 'read'),
        ('11111111-1111-4111-8111-111111111111', '33333333-3333-4333-8333-333333333333', 'delete'),
        ('22222222-2222-4222-8222-222222222222', '33333333-3333-4333-8333-333333333333', 'read'),
        ('22222222-2222-4222-8222-222222222222', '33333333-3333-4333-8333-333333333333', 'delete'),
        ('22222222-2222-4222-8222-222222222222', '44444444-4444-4444-8444-444444444444', 'manage')`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`DROP TABLE "user_deletion_receipts"`);
    await queryRunner.query(`DROP TABLE "rbac_assignments"`);
    await queryRunner.query(`DROP TABLE "rbac_role_grants"`);
    await queryRunner.query(`DROP TABLE "rbac_permissions"`);
    await queryRunner.query(`DROP TABLE "rbac_roles"`);
    await queryRunner.query(`DROP TABLE "rbac_policy"`);
  }
}
