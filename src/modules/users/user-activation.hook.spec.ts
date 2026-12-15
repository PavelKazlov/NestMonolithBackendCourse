import {
  UserActivationHook,
  UserActivationHooks,
} from './user-activation.hook';

describe('UserActivationHooks', () => {
  it('без обработчиков ничего не делает', async () => {
    await expect(
      new UserActivationHooks().onActivated('u1'),
    ).resolves.toBeUndefined();
  });

  it('вызывает обработчики по очереди, в порядке регистрации', async () => {
    const calls: string[] = [];
    const hook = (name: string): UserActivationHook => ({
      onActivated: async (userId: string) => {
        await Promise.resolve();
        calls.push(`${name}:${userId}`);
      },
    });
    const hooks = new UserActivationHooks();
    hooks.register(hook('rbac'));
    hooks.register(hook('other'));
    await hooks.onActivated('u1');
    expect(calls).toEqual(['rbac:u1', 'other:u1']);
  });

  it('ошибка обработчика пробрасывается (откатит транзакцию активации)', async () => {
    const hooks = new UserActivationHooks();
    hooks.register({ onActivated: () => Promise.reject(new Error('boom')) });
    await expect(hooks.onActivated('u1')).rejects.toThrow('boom');
  });
});
