import { MailMessage } from '@/core/mail/mail-sender';
import { ConfirmationMethod } from '@/modules/auth/registration/registration-challenge.entity';
import { EMAIL_CHANGE_TTL_SECONDS } from './email-change.constants';

const TTL_MINUTES = EMAIL_CHANGE_TTL_SECONDS / 60;

/**
 * Письмо на НОВЫЙ адрес (спека 1.5, 1.3.2): «отправить секрет только на
 * newEmail». Письмо доказывает доступ к новому ящику; личность пользователя
 * подтверждает действующая сессия при confirm.
 *
 * Magic link: `https://app.example/profile/email/confirm#token=<id.secret>`.
 * Токен во ФРАГМЕНТЕ: браузер не отправляет его ни серверу, ни в `Referer`.
 * Открытие ссылки (GET) ничего не меняет — страница читает `location.hash`
 * и отправляет POST с cookie сессии. Почтовый сканер, открывший ссылку,
 * email не сменит.
 */
export function buildEmailChangeMail(
  to: string,
  method: ConfirmationMethod,
  challengeId: string,
  secret: string,
  confirmUrl: string,
): MailMessage {
  const subject = 'Подтвердите новый адрес почты';
  const warning =
    'Если вы не меняли адрес в своём аккаунте, просто проигнорируйте письмо.';

  if (method === ConfirmationMethod.Otp) {
    return {
      to,
      subject,
      text:
        `Код подтверждения нового адреса: ${secret}\n\n` +
        `Код действует ${TTL_MINUTES} минут. Введите его в профиле, ` +
        `не выходя из аккаунта. ${warning}`,
    };
  }

  const token = `${challengeId}.${secret}`;
  const link = `${confirmUrl}#token=${encodeURIComponent(token)}`;
  return {
    to,
    subject,
    text:
      `Чтобы подтвердить новый адрес, откройте ссылку в браузере, где вы ` +
      `вошли в аккаунт, и нажмите «Подтвердить»:\n${link}\n\n` +
      `Ссылка действует ${TTL_MINUTES} минут и срабатывает один раз. ${warning}`,
  };
}
