import { UserStatus } from '@/modules/users/user.entity';
import type { UserProfileRow } from '@/modules/users/users.service';
import { toSafeProfile } from './safe-profile';

const BASE = 'https://api.example.test';

const row = (over: Partial<UserProfileRow> = {}): UserProfileRow => ({
  id: '0b6f3c4e-2d1a-4f5b-9c8d-7e6f5a4b3c2d',
  email: 'anna@example.com',
  displayName: 'Anna',
  photoKey: 'k_123',
  status: UserStatus.Active,
  createdAt: new Date('2026-12-01T10:00:00Z'),
  updatedAt: new Date('2026-12-02T11:30:00Z'),
  ...over,
});

describe('toSafeProfile (1.4)', () => {
  it('ровно семь полей: лишнее из строки не проходит, ключ фото не выходит', () => {
    // Запрос «по ошибке» выбрал лишние колонки — проектор их не знает.
    const leaky = { ...row(), passwordHash: '$argon2id$...', roles: ['admin'] };

    const profile = toSafeProfile(leaky, BASE);

    expect(profile).toEqual({
      id: '0b6f3c4e-2d1a-4f5b-9c8d-7e6f5a4b3c2d',
      email: 'anna@example.com',
      displayName: 'Anna',
      photoUrl: `${BASE}/users/0b6f3c4e-2d1a-4f5b-9c8d-7e6f5a4b3c2d/photo`,
      status: 'active',
      createdAt: '2026-12-01T10:00:00.000Z',
      updatedAt: '2026-12-02T11:30:00.000Z',
    });
    expect(JSON.stringify(profile)).not.toContain('k_123');
  });

  it.each([
    ['фото нет', { photoKey: null }],
    ['deleting', { status: UserStatus.Deleting }],
    ['deleted', { status: UserStatus.Deleted }],
  ])('photoUrl = null: %s', (_case, over) => {
    expect(toSafeProfile(row(over), BASE).photoUrl).toBeNull();
  });
});
