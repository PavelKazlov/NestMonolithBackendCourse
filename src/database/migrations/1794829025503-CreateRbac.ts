import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Задание 1.1. Семь таблиц RBAC.
 *
 * Файл СГЕНЕРИРОВАН командой
 *   npm run migration:generate --name=CreateRbac
 * и отформатирован. Руками добавлена одна строка: INSERT единственной строки
 * `rbac_policy_state` (генератор сравнивает только схему, данных он не пишет).
 *
 * Что создаётся:
 * - `roles`, `permissions`: уникальное имя (индекс) и CHECK по шаблону
 *   `^[a-z][a-z0-9._-]{0,63}$` — тот же, что в DTO;
 * - `permission_actions`: уникальная пара (permission_id, name), CASCADE
 *   при удалении разрешения;
 * - `grants`: уникальная пара (role_id, permission_id), флаг `all_actions`,
 *   RESTRICT на роль и разрешение;
 * - `grant_actions`: PK (grant_id, permission_action_id), CASCADE от
 *   назначения, RESTRICT на действие;
 * - `user_roles`: PK (user_id, role_id), CASCADE от пользователя, RESTRICT
 *   на роль;
 * - `rbac_policy_state`: одна строка (CHECK id = 1) с версией политики.
 *
 * Где каскад, а где запрет, решает вопрос «зависимая это часть или
 * независимая связь». Действия разрешения и выбранные действия назначения —
 * части, они удаляются вместе с владельцем. Роль пользователя и назначение
 * роли — независимые связи: их удаление снимает чьи-то права, поэтому БД
 * требует сначала убрать связь явно (спека, «Типичные сбои»).
 *
 * Начальные роли и разрешения миграция НЕ создаёт: это делает начальная
 * загрузка при старте приложения (rbac-bootstrap.ts). Ей нужен id
 * администратора из env, а миграция не должна зависеть от окружения.
 */

export class CreateRbac1794829025503 implements MigrationInterface {
  name = 'CreateRbac1794829025503';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `CREATE TABLE "roles" ("id" uuid NOT NULL, "name" character varying(64) NOT NULL, "description" character varying(500), "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "CHK_roles_name" CHECK ("name" ~ '^[a-z][a-z0-9._-]{0,63}$'), CONSTRAINT "PK_roles" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_roles_name" ON "roles" ("name") `,
    );
    await queryRunner.query(
      `CREATE TABLE "user_roles" ("user_id" uuid NOT NULL, "role_id" uuid NOT NULL, CONSTRAINT "PK_user_roles" PRIMARY KEY ("user_id", "role_id"))`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_user_roles_role_id" ON "user_roles" ("role_id") `,
    );
    await queryRunner.query(
      `CREATE TABLE "permission_actions" ("id" uuid NOT NULL, "permission_id" uuid NOT NULL, "name" character varying(64) NOT NULL, CONSTRAINT "CHK_permission_actions_name" CHECK ("name" ~ '^[a-z][a-z0-9._-]{0,63}$'), CONSTRAINT "PK_permission_actions" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_permission_actions_permission_name" ON "permission_actions" ("permission_id", "name") `,
    );
    await queryRunner.query(
      `CREATE TABLE "permissions" ("id" uuid NOT NULL, "name" character varying(64) NOT NULL, "description" character varying(500), "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "CHK_permissions_name" CHECK ("name" ~ '^[a-z][a-z0-9._-]{0,63}$'), CONSTRAINT "PK_permissions" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_permissions_name" ON "permissions" ("name") `,
    );
    await queryRunner.query(
      `CREATE TABLE "grants" ("id" uuid NOT NULL, "role_id" uuid NOT NULL, "permission_id" uuid NOT NULL, "all_actions" boolean NOT NULL, "created_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "PK_grants" PRIMARY KEY ("id"))`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_grants_permission_id" ON "grants" ("permission_id") `,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_grants_role_permission" ON "grants" ("role_id", "permission_id") `,
    );
    await queryRunner.query(
      `CREATE TABLE "rbac_policy_state" ("id" smallint NOT NULL, "version" bigint NOT NULL DEFAULT '0', "updated_at" TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(), CONSTRAINT "CHK_rbac_policy_state_version" CHECK ("version" >= 0), CONSTRAINT "CHK_rbac_policy_state_single_row" CHECK ("id" = 1), CONSTRAINT "PK_rbac_policy_state" PRIMARY KEY ("id"))`,
    );
    // Единственная строка версии. Версия 0 = «политика ещё пуста».
    await queryRunner.query(
      `INSERT INTO "rbac_policy_state" ("id", "version") VALUES (1, 0)`,
    );
    await queryRunner.query(
      `CREATE TABLE "grant_actions" ("grant_id" uuid NOT NULL, "permission_action_id" uuid NOT NULL, CONSTRAINT "PK_grant_actions" PRIMARY KEY ("grant_id", "permission_action_id"))`,
    );
    await queryRunner.query(
      `CREATE INDEX "IDX_grant_actions_permission_action_id" ON "grant_actions" ("permission_action_id") `,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" ADD CONSTRAINT "FK_user_roles_user_id" FOREIGN KEY ("user_id") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" ADD CONSTRAINT "FK_user_roles_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE RESTRICT ON UPDATE NO ACTION`,
    );
    await queryRunner.query(
      `ALTER TABLE "permission_actions" ADD CONSTRAINT "FK_permission_actions_permission_id" FOREIGN KEY ("permission_id") REFERENCES "permissions"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
    await queryRunner.query(
      `ALTER TABLE "grants" ADD CONSTRAINT "FK_grants_role_id" FOREIGN KEY ("role_id") REFERENCES "roles"("id") ON DELETE RESTRICT ON UPDATE NO ACTION`,
    );
    await queryRunner.query(
      `ALTER TABLE "grants" ADD CONSTRAINT "FK_grants_permission_id" FOREIGN KEY ("permission_id") REFERENCES "permissions"("id") ON DELETE RESTRICT ON UPDATE NO ACTION`,
    );
    await queryRunner.query(
      `ALTER TABLE "grant_actions" ADD CONSTRAINT "FK_grant_actions_grant_id" FOREIGN KEY ("grant_id") REFERENCES "grants"("id") ON DELETE CASCADE ON UPDATE NO ACTION`,
    );
    await queryRunner.query(
      `ALTER TABLE "grant_actions" ADD CONSTRAINT "FK_grant_actions_permission_action_id" FOREIGN KEY ("permission_action_id") REFERENCES "permission_actions"("id") ON DELETE RESTRICT ON UPDATE NO ACTION`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "grant_actions" DROP CONSTRAINT "FK_grant_actions_permission_action_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "grant_actions" DROP CONSTRAINT "FK_grant_actions_grant_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "grants" DROP CONSTRAINT "FK_grants_permission_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "grants" DROP CONSTRAINT "FK_grants_role_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "permission_actions" DROP CONSTRAINT "FK_permission_actions_permission_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" DROP CONSTRAINT "FK_user_roles_role_id"`,
    );
    await queryRunner.query(
      `ALTER TABLE "user_roles" DROP CONSTRAINT "FK_user_roles_user_id"`,
    );
    await queryRunner.query(
      `DROP INDEX "public"."IDX_grant_actions_permission_action_id"`,
    );
    await queryRunner.query(`DROP TABLE "grant_actions"`);
    await queryRunner.query(`DROP TABLE "rbac_policy_state"`);
    await queryRunner.query(`DROP INDEX "public"."UQ_grants_role_permission"`);
    await queryRunner.query(`DROP INDEX "public"."IDX_grants_permission_id"`);
    await queryRunner.query(`DROP TABLE "grants"`);
    await queryRunner.query(`DROP INDEX "public"."UQ_permissions_name"`);
    await queryRunner.query(`DROP TABLE "permissions"`);
    await queryRunner.query(
      `DROP INDEX "public"."UQ_permission_actions_permission_name"`,
    );
    await queryRunner.query(`DROP TABLE "permission_actions"`);
    await queryRunner.query(`DROP INDEX "public"."IDX_user_roles_role_id"`);
    await queryRunner.query(`DROP TABLE "user_roles"`);
    await queryRunner.query(`DROP INDEX "public"."UQ_roles_name"`);
    await queryRunner.query(`DROP TABLE "roles"`);
  }
}
