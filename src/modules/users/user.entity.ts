import {
  Check,
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

/**
 * Стадии жизни аккаунта.
 * - `pending` — зарегистрирован, но email ещё не подтверждён. Почта уже занята
 *   (повторная регистрация даст 409), а войти ещё нельзя.
 * - `active` — подтверждён или зарегистрирован без подтверждения.
 *   ЕДИНСТВЕННЫЙ статус, с которым можно войти и пользоваться токенами (1.2).
 * - `blocked` — заблокирован администратором.
 * - `deleting` — идёт фоновое удаление (задание 1.6).
 * - `deleted` — удалён, осталась анонимная «надгробная» запись (1.6).
 *
 * `blocked`, `deleting` и `deleted` добавлены в задании 1.2: спека 1.2
 * (сценарий 7) требует, чтобы эти статусы не проходили вход, access и refresh,
 * и тесты проверяют каждый. Код аутентификации сравнивает статус с `active`,
 * а не перечисляет «плохие» статусы. Поэтому любой будущий статус по умолчанию
 * будет запрещён (deny by default), а не случайно разрешён.
 */
export enum UserStatus {
  Pending = 'pending',
  Active = 'active',
  Blocked = 'blocked',
  Deleting = 'deleting',
  Deleted = 'deleted',
}

/** Имя уникального индекса по email. Нужно, чтобы распознать конфликт (см. pg-errors.ts). */
export const USERS_EMAIL_UNIQUE = 'UQ_users_email';

/** Уникальный индекс по ключу фотографии (спека 1.4: один объект — один профиль). */
export const USERS_PHOTO_KEY_UNIQUE = 'UQ_users_photo_key';

/** Максимальная длина имени в кодовых точках (спека 1.4, раздел 1.3.3). */
export const DISPLAY_NAME_MAX_LENGTH = 80;

/**
 * Таблица `users` (спека 1.0, «Модель»).
 *
 * TypeORM-сущность — это описание таблицы на TypeScript. По ней:
 * - `migration:generate` строит SQL миграции (сравнивает сущности со схемой БД);
 * - репозиторий превращает строки БД в объекты этого класса и обратно.
 *
 * Имена колонок в БД задаём явно в snake_case (`password_hash`), а в коде
 * используем camelCase (`passwordHash`). Это общепринятые соглашения обоих миров.
 */
@Entity('users')
// Уникальный индекс — единственная НАДЁЖНАЯ защита от дубликатов email.
// Проверка «SELECT ... WHERE email = ?» перед INSERT не спасает от гонки:
// два параллельных запроса оба увидят «email свободен» и оба вставят строку.
// Уникальный индекс пропустит только первую вставку, вторая получит ошибку 23505.
@Index(USERS_EMAIL_UNIQUE, ['email'], { unique: true })
// 1.4: два профиля не могут ссылаться на один объект хранилища. NULL
// в уникальном индексе PostgreSQL не считаются равными, поэтому пользователей
// без фото может быть сколько угодно.
@Index(USERS_PHOTO_KEY_UNIQUE, ['photoKey'], { unique: true })
// 1.4: правила имени из спеки (раздел 1.3.3) дублируются в БД — последний
// рубеж, если кто-то запишет строку в обход API. Приложение (1.5) обрежет
// пробелы и нормализует NFC ДО записи; база только не пропустит нарушение:
// - `char_length` в PostgreSQL считает символы (кодовые точки), а не байты,
//   поэтому «от 1 до 80» здесь ровно то, что в спеке; верхнюю границу
//   держит ещё и `varchar(80)`;
// - `!~` — «не совпадает с регулярным выражением»; `\u0001-\u001F` и
//   `\u007F-\u009F` — управляющие символы C0 и C1 (U+0000 PostgreSQL
//   в text хранить не умеет вовсе);
// - `IS NFC NORMALIZED` (PostgreSQL 13+) — строка уже в форме NFC: «é»
//   одной кодовой точкой, а не «e» + комбинируемый акцент.
@Check(
  'CHK_users_display_name',
  `"display_name" IS NULL OR (char_length("display_name") BETWEEN 1 AND ${DISPLAY_NAME_MAX_LENGTH} AND "display_name" !~ '[\\u0001-\\u001F\\u007F-\\u009F]' AND "display_name" IS NFC NORMALIZED)`,
)
// Формат ключа — тот же, что `PHOTO_KEY_PATTERN` в core/storage/photo-storage.ts.
@Check(
  'CHK_users_photo_key',
  `"photo_key" IS NULL OR "photo_key" ~ '^[A-Za-z0-9_-]{1,128}$'`,
)
export class User {
  /**
   * UUID генерирует приложение (`randomUUID()`), а не БД.
   * Так не нужно расширение `uuid-ossp`, и id известен ещё до INSERT.
   * UUID, а не автоинкремент: по `id=42` легко перебирать соседние аккаунты
   * и оценить, сколько всего пользователей. UUID не угадывается.
   */
  @PrimaryColumn('uuid', { primaryKeyConstraintName: 'PK_users' })
  id!: string;

  /**
   * Нормализованный email: без крайних пробелов, в нижнем регистре.
   * Нормализует DTO до того, как значение попадает сюда, поэтому
   * `User@Example.com` и `user@example.com` — одна запись в индексе.
   * 254 — максимальная длина адреса по RFC 5321.
   */
  @Column({ type: 'varchar', length: 254 })
  email!: string;

  /**
   * Строка Argon2id вида `$argon2id$v=19$m=19456,t=2,p=1$<соль>$<хеш>`.
   * Соль и параметры уже внутри строки, отдельная колонка для соли не нужна.
   *
   * `select: false` — колонка НЕ загружается обычными `find*()`. Хеш нужен
   * только при входе (1.2), и там его запросят явно (`addSelect`). Так хеш
   * не утечёт в ответ API или в лог, если кто-то вернёт сущность целиком.
   */
  @Column({
    name: 'password_hash',
    type: 'varchar',
    length: 255,
    select: false,
  })
  passwordHash!: string;

  /**
   * `enumName` задаёт имя типа в PostgreSQL (`CREATE TYPE user_status AS ENUM`).
   * Без него TypeORM придумает имя `users_status_enum`.
   */
  @Column({ type: 'enum', enum: UserStatus, enumName: 'user_status' })
  status!: UserStatus;

  /**
   * Отображаемое имя (1.4). `null` — имя не задано. Хранится уже
   * нормализованным: просмотр отдаёт его как есть, без повторной коррекции.
   * Записывать его будет изменение профиля (1.5).
   */
  @Column({
    name: 'display_name',
    type: 'varchar',
    length: DISPLAY_NAME_MAX_LENGTH,
    nullable: true,
  })
  displayName!: string | null;

  /**
   * Непрозрачный ключ объекта фотографии в хранилище (1.4). `null` — фото нет.
   *
   * Это ВНУТРЕННЯЯ ссылка: наружу выходит только `photoUrl` вида
   * `{PUBLIC_API_BASE_URL}/users/{id}/photo`, который вычисляется на лету
   * и в БД не хранится (иначе смена адреса API потребовала бы массового
   * UPDATE, а два адреса одного объекта могли бы разойтись — нарушение BCNF).
   *
   * `select: false` — как у `passwordHash`: обычные `find*()` ключ не
   * загружают. Нужен он только операции фотографии, и там его просят явно.
   */
  @Column({
    name: 'photo_key',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  photoKey!: string | null;

  /** timestamptz — время с часовым поясом. Хранится в UTC, сравнения корректны. */
  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
