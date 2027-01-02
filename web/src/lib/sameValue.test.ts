import { expect, it } from 'vitest';
import { sameValue } from './sameValue';

it('ignores object key order and undefined keys, not array order or values', () => {
  expect(sameValue([{ a: '1', b: { c: 2, d: 3 } }], [{ b: { d: 3, c: 2 }, a: '1' }])).toBe(true);
  expect(sameValue({ a: 1, b: undefined }, { a: 1 })).toBe(true);
  expect(sameValue(undefined, undefined)).toBe(true);
  expect(sameValue(null, {})).toBe(false);
  expect(sameValue(undefined, [])).toBe(false);
  expect(sameValue({ a: 1 }, { a: 2 })).toBe(false);
  expect(sameValue({ a: 1 }, { a: 1, b: 2 })).toBe(false);
  expect(sameValue([1, 2], [2, 1])).toBe(false);
  expect(sameValue([], {})).toBe(false);
});
