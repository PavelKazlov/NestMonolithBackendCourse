import { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Задание 1.4. Профильные поля пользователя: `display_name` и `photo_key`.
 *
 * Файл СГЕНЕРИРОВАН командой
 *   npm run migration:generate --name=AddUserProfileFields
 * и отформатирован. Одна правка руками: в регулярном выражении CHECK
 * обратные слэши удвоены (`\\u0001`). В шаблонной строке JS `\u0001` сразу
 * превратился бы в сам управляющий символ, а нам нужно, чтобы до PostgreSQL
 * дошёл текст `\u0001` — escape-последовательность его регулярных выражений.
 *
 * Что добавляется:
 * - `display_name varchar(80) NULL` — имя; CHECK: 1–80 кодовых точек, без
 *   управляющих символов C0/C1, в форме NFC (спека 1.4, раздел 1.3.3);
 * - `photo_key varchar(128) NULL` — непрозрачный ключ объекта в хранилище;
 *   CHECK формата `[A-Za-z0-9_-]{1,128}` (ключ не может стать путём с `../`)
 *   и уникальный индекс `UQ_users_photo_key` (один объект — один профиль).
 *
 * Обе колонки NULL без значения по умолчанию: существующие строки получают
 * NULL («имя не задано», «фото нет»), переписывать таблицу не нужно.
 * `photoUrl` не хранится: он вычисляется из `PUBLIC_API_BASE_URL` и `id`.
 */
export class AddUserProfileFields1797834585248 implements MigrationInterface {
  name = 'AddUserProfileFields1797834585248';

  public async up(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "users" ADD "display_name" character varying(80)`,
    );
    await queryRunner.query(
      `ALTER TABLE "users" ADD "photo_key" character varying(128)`,
    );
    await queryRunner.query(
      `CREATE UNIQUE INDEX "UQ_users_photo_key" ON "users" ("photo_key") `,
    );
    await queryRunner.query(
      `ALTER TABLE "users" ADD CONSTRAINT "CHK_users_photo_key" CHECK ("photo_key" IS NULL OR "photo_key" ~ '^[A-Za-z0-9_-]{1,128}$')`,
    );
    await queryRunner.query(
      `ALTER TABLE "users" ADD CONSTRAINT "CHK_users_display_name" CHECK ("display_name" IS NULL OR (char_length("display_name") BETWEEN 1 AND 80 AND "display_name" !~ '[\\u0001-\\u001F\\u007F-\\u009F]' AND "display_name" IS NFC NORMALIZED))`,
    );
  }

  public async down(queryRunner: QueryRunner): Promise<void> {
    await queryRunner.query(
      `ALTER TABLE "users" DROP CONSTRAINT "CHK_users_display_name"`,
    );
    await queryRunner.query(
      `ALTER TABLE "users" DROP CONSTRAINT "CHK_users_photo_key"`,
    );
    await queryRunner.query(`DROP INDEX "public"."UQ_users_photo_key"`);
    await queryRunner.query(`ALTER TABLE "users" DROP COLUMN "photo_key"`);
    await queryRunner.query(`ALTER TABLE "users" DROP COLUMN "display_name"`);
  }
}
