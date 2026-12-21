import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Задание 1.5. Изменение данных пользователя: две новые таблицы.
 *
 * Файл СГЕНЕРИРОВАН командой
 *   npm run migration:generate --name=AddEmailChangeAndStorageCleanup
 * по сущностям и отформатирован; SQL не правился.
 *
 * - `email_change_challenges` — подтверждение нового email владельцем
 *   (OTP или magic link). Частичный уникальный индекс
 *   `UQ_email_change_challenges_open_user` допускает один непогашенный
 *   challenge на пользователя; CHECK связывают `consumed_at` с
 *   `consumed_reason` и `attempts_exhausted` с `attempts = 5`. Колонки
 *   `expires_at` нет: срок = `last_sent_at + 10 минут` (BCNF).
 * - `storage_cleanup_jobs` — надёжное удаление объектов хранилища: одно
 *   задание на ключ (`UQ_storage_cleanup_jobs_object_key`), частичный индекс
 *   `IDX_storage_cleanup_jobs_due` для выборки ждущих заданий обработчиком.
 *
 * Таблица `users` не меняется: `display_name` и `photo_key` с их CHECK
 * появились в 1.4.
 */

export class AddEmailChangeAndStorageCleanup1797838213028 implements MigrationInterface {
  name = 'AddEmailChangeAndStorageCleanup1797838213028';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE TYPE "public"."storage_cleanup_reason" AS ENUM('photo_replaced', 'photo_cleared', 'orphan_upload')`,
    );
    await queryRunner.query(
      `CREATE TYPE "public"."storage_cleanup_status" AS ENUM('queued', 'succeeded', 'failed')`,
    );
    await queryRunner.query(
      `CREATE TABLE "storage_cleanup_jobs" ("id" uuid NOT NULL, "object_key" character varying(128) NOT NULL, "reason" "public"."storage_cleanup_reason" NOT NULL, "status" "public"."storage_cleanup_status" NOT NULL DEFAULT 'queued', "attempts" smallint NOT NULL DEFAULT '0', "next_attempt_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "last_error_code" character varying(64), "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "CHK_storage_cleanup_jobs_object_key" CHECK ("object_key" ~ '^[A-Za-z0-9_-]{1,128}$'), CONSTRAINT "CHK_storage_cleanup_jobs_attempts" CHECK ("attempts" >= 0 AND "attempts" <= 5), CONSTRAINT "PK_storage_cleanup_jobs" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_storage_cleanup_jobs_due" ON "storage_cleanup_jobs" ("next_attempt_at") WHERE "status" = 'queued'`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_storage_cleanup_jobs_object_key" ON "storage_cleanup_jobs" ("object_key") `,
    );
    await queryRunner.query(
      `CREATE TYPE "public"."email_change_method" AS ENUM('otp', 'magic_link')`,
    );
    await queryRunner.query(
      `CREATE TYPE "public"."email_change_consumed_reason" AS ENUM('confirmed', 'replaced', 'attempts_exhausted', 'email_conflict', 'admin_override', 'user_inactive')`,
    );
    await queryRunner.query(
      `CREATE TABLE "email_change_challenges" ("id" uuid NOT NULL, "user_id" uuid NOT NULL, "new_email" character varying(254) NOT NULL, "method" "public"."email_change_method" NOT NULL, "secret_hash" bytea NOT NULL, "last_sent_at" TIMESTAMP WITH TIME ZONE NOT NULL, "attempts" smallint NOT NULL DEFAULT '0', "consumed_at" TIMESTAMP WITH TIME ZONE, "consumed_reason" "public"."email_change_consumed_reason", "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "CHK_email_change_challenges_exhausted" CHECK ("consumed_reason" IS DISTINCT FROM 'attempts_exhausted' OR "attempts" = 5), CONSTRAINT "CHK_email_change_challenges_consumed" CHECK (("consumed_at" IS NULL) = ("consumed_reason" IS NULL)), CONSTRAINT "CHK_email_change_challenges_attempts" CHECK ("attempts" >= 0 AND "attempts" <= 5), CONSTRAINT "PK_email_change_challenges" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_email_change_challenges_user_id" ON "email_change_challenges" ("user_id") `,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_email_change_challenges_open_user" ON "email_change_challenges" ("user_id") WHERE "consumed_at" IS NULL`,
    );
    await queryRunner.query(
      `ALTER TABLE "email_change_challenges" ADD CONSTRAINT "FK_email_change_challenges_user_id" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "email_change_challenges" DROP CONSTRAINT "FK_email_change_challenges_user_id"`,
    );
    await queryRunner.query(
      `DROP INDEX "public"."UQ_email_change_challenges_open_user"`,
    );
    await queryRunner.query(
      `DROP INDEX "public"."IDX_email_change_challenges_user_id"`,
    );
    await queryRunner.query(`DROP TABLE "email_change_challenges"`);
    await queryRunner.query(
      `DROP TYPE "public"."email_change_consumed_reason"`,
    );
    await queryRunner.query(`DROP TYPE "public"."email_change_method"`);
    await queryRunner.query(
      `DROP INDEX "public"."UQ_storage_cleanup_jobs_object_key"`,
    );
    await queryRunner.query(
      `DROP INDEX "public"."IDX_storage_cleanup_jobs_due"`,
    );
    await queryRunner.query(`DROP TABLE "storage_cleanup_jobs"`);
    await queryRunner.query(`DROP TYPE "public"."storage_cleanup_status"`);
    await queryRunner.query(`DROP TYPE "public"."storage_cleanup_reason"`);
  }
}
