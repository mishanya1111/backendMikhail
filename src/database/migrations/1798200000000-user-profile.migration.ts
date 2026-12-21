import { MigrationInterface, QueryRunner } from 'typeorm';

export class Migration1798200000000 implements MigrationInterface {
  name = 'Migration1798200000000';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "users" ADD "display_name" character varying(80)`,
    );
    await queryRunner.query(
      `ALTER TABLE "users" ADD "photo_key" character varying(128)`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(`ALTER TABLE "users" DROP COLUMN "photo_key"`);
    await queryRunner.query(`ALTER TABLE "users" DROP COLUMN "display_name"`);
  }
}
