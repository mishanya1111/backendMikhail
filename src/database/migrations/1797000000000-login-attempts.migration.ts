import { MigrationInterface, QueryRunner } from 'typeorm';

export class Migration1797000000000 implements MigrationInterface {
  name = 'Migration1797000000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TYPE "public"."users_status_enum" ADD VALUE IF NOT EXISTS 'blocked'`,
    );
    await queryRunner.query(
      `ALTER TYPE "public"."users_status_enum" ADD VALUE IF NOT EXISTS 'deleting'`,
    );
    await queryRunner.query(
      `ALTER TYPE "public"."users_status_enum" ADD VALUE IF NOT EXISTS 'deleted'`,
    );
    await queryRunner.query(
      `CREATE TYPE "public"."login_attempts_method_enum" AS ENUM('otp', 'magic_link')`,
    );
    await queryRunner.query(
      `CREATE TYPE "public"."login_attempts_consumed_reason_enum" AS ENUM('replaced', 'confirmed', 'attempts_exhausted', 'user_inactive')`,
    );
    await queryRunner.query(
      `CREATE TABLE "login_attempts" ("id" uuid NOT NULL DEFAULT uuid_generate_v4(), "user_id" uuid NOT NULL, "method" "public"."login_attempts_method_enum" NOT NULL, "secret_hash" character varying(128) NOT NULL, "attempts" integer NOT NULL DEFAULT '0', "last_sent_at" TIMESTAMP WITH TIME ZONE NOT NULL, "consumed_at" TIMESTAMP WITH TIME ZONE, "consumed_reason" "public"."login_attempts_consumed_reason_enum", "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "PK_login_attempts" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_login_attempts_open_user" ON "login_attempts" ("user_id") WHERE "consumed_at" IS NULL`,
    );
    await queryRunner.query(
      `ALTER TABLE "login_attempts" ADD CONSTRAINT "FK_login_attempts_user" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "login_attempts" DROP CONSTRAINT "FK_login_attempts_user"`,
    );
    await queryRunner.query(
      `DROP INDEX "public"."UQ_login_attempts_open_user"`,
    );
    await queryRunner.query(`DROP TABLE "login_attempts"`);
    await queryRunner.query(
      `DROP TYPE "public"."login_attempts_consumed_reason_enum"`,
    );
    await queryRunner.query(`DROP TYPE "public"."login_attempts_method_enum"`);
  }
}
