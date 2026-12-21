import { displayNameProblem, normalizeDisplayName } from './display-name';

describe('displayName', () => {
  it('нормализация: trim и NFC; не строку не трогает', () => {
    // «й» из двух кодовых точек (и + кратка) → одна кодовая точка.
    expect(normalizeDisplayName('  й  ')).toBe('й');
    expect(normalizeDisplayName(null)).toBeNull();
  });

  it('длина в кодовых точках: 80 эмодзи можно, 81 — нет; пустое — нет', () => {
    expect(displayNameProblem('😀'.repeat(80))).toBeNull();
    expect(displayNameProblem('😀'.repeat(81))).toMatch(/at most 80/);
    expect(displayNameProblem('')).toMatch(/empty/);
  });

  it('управляющие символы запрещены', () => {
    expect(displayNameProblem('a\u0000b')).toMatch(/control/);
    expect(displayNameProblem('a\u0085b')).toMatch(/control/);
  });
});
