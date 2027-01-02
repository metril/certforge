import { useRef } from 'react';
import { sameValue } from './sameValue';

/** True once `value` differs from its first-render snapshot. Object key order
 * is ignored: a form rebuilds its config in the schema's order, not the saved one.
 * Sheets that mount per open take the snapshot when they open. */
export function useDirty(value: unknown): boolean {
  const initial = useRef<{ value: unknown }>(undefined as unknown as { value: unknown });
  if (initial.current === undefined) initial.current = { value };
  return !sameValue(value, initial.current.value);
}
