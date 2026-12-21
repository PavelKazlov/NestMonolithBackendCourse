import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { IsNull, Repository } from 'typeorm';

import { UserDeactivationHook } from '@/modules/users/user-deactivation.hook';
import {
  LoginChallenge,
  LoginChallengeConsumedReason,
} from './login-challenge.entity';

/**
 * Погасить открытую попытку входа, когда пользователь перестал быть
 * `active` (спека 1.5, шаг 12 PATCH: «погасить непогашенные login- и
 * email-change challenge с причиной `user_inactive`»).
 *
 * Confirm входа (1.2) и так перепроверяет статус под блокировкой и не
 * выдаст токены заблокированному. Погашение здесь делает состояние явным:
 * попытка закрыта с понятной причиной в момент блокировки, а не «висит» до
 * следующего запроса.
 *
 * Репозиторий подхватывает транзакцию блокировки (`typeorm-transactional`),
 * поэтому погашение фиксируется вместе со статусом.
 */
@Injectable()
export class LoginDeactivationHook extends UserDeactivationHook {
  constructor(
    @InjectRepository(LoginChallenge)
    private readonly challenges: Repository<LoginChallenge>,
  ) {
    super();
  }

  async onDeactivated(userId: string): Promise<void> {
    await this.challenges.update(
      { userId, consumedAt: IsNull() },
      {
        consumedAt: new Date(),
        consumedReason: LoginChallengeConsumedReason.UserInactive,
      },
    );
  }
}
