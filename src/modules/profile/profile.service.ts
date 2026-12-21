import { Injectable, Logger } from '@nestjs/common';
import { performance } from 'node:perf_hooks';
import type { Readable } from 'node:stream';

import { AuditLogger } from '@/core/audit/audit-logger';
import { ConfigService } from '@/core/config/config.service';
import { PhotoStorage } from '@/core/storage/photo-storage';
import {
  RbacDecision,
  RbacService,
} from '@/modules/rbac/authorization/rbac.service';
import { USERS_PERMISSION } from '@/modules/rbac/rbac.constants';
import {
  authorizationUnavailableError,
  permissionDeniedError,
  RbacUnavailableError,
} from '@/modules/rbac/rbac.errors';
import { UsersService } from '@/modules/users/users.service';
import {
  photoNotFoundError,
  photoUnavailableError,
  userNotFoundError,
} from './profile.errors';
import { hasVisiblePhoto, SafeProfile, toSafeProfile } from './safe-profile';
import { CANONICAL_UUID } from './user-id.pipe';

/** Чей профиль запрошен: свой или чужой. Пишется в журнал. */
export type ProfileScope = 'self' | 'foreign';

/** Какая операция читает профиль. Пишется в журнал. */
type ProfileOperation = 'profile' | 'photo';

/** Фото, готовое к отправке: поток и размер. */
export interface PhotoContent {
  body: Readable;
  size: number;
}

/**
 * Просмотр профиля и фотографии (задание 1.4).
 *
 * На входе — уже ДОПУЩЕННЫЙ запрос: глобальный `AuthorizationGuard` (1.3)
 * проверил access JWT, актуальный статус `active` и `users@read`. Здесь
 * остаётся то, что зависит от конкретного `userId`:
 *
 * 1. `userId === actorUserId` → свой профиль, `users@read` уже достаточно;
 * 2. иначе — `users@read_any` ДО поиска цели. Без него 403 одинаково для
 *    существующего и вымышленного id: по разнице «403 или 404» нельзя
 *    выяснить, какие пользователи есть (IDOR, перебор);
 * 3. только теперь — поиск; нет строки → 404;
 * 4. проектор с разрешающим списком.
 *
 * Почему не `OwnershipChecker` из 1.3. Он проверяет владельца ПОСЛЕ чтения
 * ресурса и отвечает `ownership_denied`. Здесь владелец — сам id из пути,
 * его можно сравнить без чтения, а спека требует проверить `read_any`
 * раньше поиска и ответить `permission_denied`.
 */
@Injectable()
export class ProfileService {
  private readonly logger = new Logger(ProfileService.name);
  private readonly baseUrl: string;

  constructor(
    private readonly users: UsersService,
    private readonly rbac: RbacService,
    private readonly storage: PhotoStorage,
    private readonly audit: AuditLogger,
    config: ConfigService,
  ) {
    this.baseUrl = config.get('PUBLIC_API_BASE_URL');
  }

  /** `GET /users/{userId}` (спека 1.4, 1.3.1). */
  async getProfile(
    actorUserId: string,
    targetUserId: string,
  ): Promise<SafeProfile> {
    const started = performance.now();
    const scope = await this.admit(actorUserId, targetUserId, 'profile');
    const report = this.reporter(
      'profile',
      scope,
      actorUserId,
      targetUserId,
      started,
    );

    const row = CANONICAL_UUID.test(targetUserId)
      ? await this.users.findProfile(targetUserId)
      : null;
    if (!row) {
      report('not_found');
      throw userNotFoundError();
    }
    report('ok');
    return toSafeProfile(row, this.baseUrl);
  }

  /** `GET /users/{userId}/photo` (спека 1.4, 1.3.2). */
  async getPhoto(
    actorUserId: string,
    targetUserId: string,
  ): Promise<PhotoContent> {
    const started = performance.now();
    const scope = await this.admit(actorUserId, targetUserId, 'photo');
    const report = this.reporter(
      'photo',
      scope,
      actorUserId,
      targetUserId,
      started,
    );

    const ref = CANONICAL_UUID.test(targetUserId)
      ? await this.users.findPhotoRef(targetUserId)
      : null;
    if (!ref) {
      report('not_found');
      throw userNotFoundError();
    }
    // Фото нет, или пользователь удаляется/удалён → 404 БЕЗ обращения
    // к хранилищу: worker удаления мог уже стереть объект.
    if (!hasVisiblePhoto(ref.status, ref.photoKey)) {
      report('photo_not_found');
      throw photoNotFoundError();
    }

    const result = await this.storage.read(ref.photoKey);
    switch (result.kind) {
      case 'found':
        report('ok');
        return { body: result.body, size: result.size };
      case 'not_found':
        // Ключ в строке есть, объекта нет — рассогласование данных, а не
        // «фото не задано». Отдельная запись уровня error — сигнал для
        // мониторинга (алерт), а клиент получает 503.
        report('photo_missing');
        this.logger.error(
          { event: 'users.photo.inconsistent', targetUserId },
          'Photo key points to a missing object',
        );
        throw photoUnavailableError();
      case 'unavailable':
        report('storage_unavailable');
        throw photoUnavailableError();
    }
  }

  /**
   * Шаги 4–5 контракта: сравнить id и, если чужой, проверить
   * `users@read_any` по АКТУАЛЬНОМУ снимку RBAC (не по роли и не по JWT).
   *
   * Сравнение — строгое `===` без преобразований: `userId` из пути против
   * `actorUserId`, который guard взял из проверенного `sub`, а не из запроса.
   */
  private async admit(
    actorUserId: string,
    targetUserId: string,
    operation: ProfileOperation,
  ): Promise<ProfileScope> {
    if (targetUserId === actorUserId) return 'self';

    const requirement = { permission: USERS_PERMISSION, action: 'read_any' };
    let decision: RbacDecision;
    try {
      decision = await this.rbac.check(actorUserId, requirement);
    } catch (error: unknown) {
      if (!(error instanceof RbacUnavailableError)) throw error;
      // Политику прочитать не удалось → 503, а не 403: «нет права» было бы
      // неправдой, а старый снимок использовать нельзя.
      this.audit.warn('authz.unavailable', {
        category: error.category,
        operation: `users.${operation}`,
        actorUserId,
      });
      throw authorizationUnavailableError();
    }

    if (!decision.allowed) {
      // Отказ ДО поиска: в записи нет `targetUserId` — существование цели
      // не проверялось и не должно угадываться даже по журналу (спека 1.5).
      this.audit.warn('authz.denied', {
        category: 'permission_denied',
        operation: `users.${operation}`,
        actorUserId,
        permission: requirement.permission,
        action: requirement.action,
        policyVersion: decision.version,
        scope: 'foreign',
      });
      throw permissionDeniedError();
    }
    return 'foreign';
  }

  /**
   * Запись аудита `users.profile.read` после допуска к поиску (спека 1.5):
   * `actorUserId`, вид операции, `self`/`foreign`, `targetUserId`, результат
   * и длительность. `requestId` pino добавляет сам.
   *
   * Что пишем:
   * - успешное чтение ЧУЖОГО профиля или фото;
   * - любой неуспех после допуска (404, рассогласование, хранилище).
   * Успешное чтение своего профиля не пишем: это самая частая и самая
   * безопасная операция, журнал бы утонул в шуме.
   *
   * Чего в записи нет никогда: email, имени, `photoUrl`, ключа объекта,
   * байтов фото, ролей и тела ответа.
   */
  private reporter(
    operation: ProfileOperation,
    scope: ProfileScope,
    actorUserId: string,
    targetUserId: string,
    started: number,
  ): (result: string) => void {
    return (result) => {
      if (result === 'ok' && scope === 'self') return;
      const fields = {
        operation,
        scope,
        actorUserId,
        targetUserId,
        result,
        durationMs: Math.round(performance.now() - started),
      };
      if (result === 'ok') this.audit.info('users.profile.read', fields);
      else this.audit.warn('users.profile.read', fields);
    };
  }
}
