import { useEffect, useRef, useState } from 'react';
import { Plus, X } from 'lucide-react';
import type { FieldProps } from '@rjsf/utils';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { IconButton } from '@/components/IconButton';
import { SegmentedControl } from '@/components/SegmentedControl';

const MAX_VARS = 20;
type From = 'json' | 'header' | 'cookie';
type Row = { id: number; name: string; from: From; path: string };

function rowsOf(formData: unknown, nextId: { current: number }): Row[] {
  const value = (formData ?? {}) as Record<string, { from?: From; path?: string }>;
  return Object.entries(value).map(([name, v]) => ({ id: nextId.current++, name, from: v?.from ?? 'json', path: v?.path ?? '' }));
}

function toObject(rows: Row[]): Record<string, { from: From; path: string }> {
  const out: Record<string, { from: From; path: string }> = {};
  for (const r of rows) if (r.name.trim() !== '') out[r.name] = { from: r.from, path: r.path };
  return out;
}

function duplicateNames(rows: Row[]): string[] {
  const seen = new Map<string, number>();
  for (const r of rows) if (r.name.trim() !== '') seen.set(r.name, (seen.get(r.name) ?? 0) + 1);
  return [...seen].filter(([, n]) => n > 1).map(([k]) => k);
}

/**
 * The REST target's `extract` (uiSchema.ts routes a name -> {from, path} map
 * here via `ui:field: 'restExtract'`): a row per variable with a name, a
 * source (JSON pointer, response header or cookie) and a path. A duplicate
 * name shows an inline error and emits `null`, so validation blocks the save.
 */
export function RestExtractField({ fieldPathId, formData, onChange, disabled, readonly }: FieldProps) {
  const nextId = useRef(0);
  const [rows, setRows] = useState<Row[]>(() => rowsOf(formData, nextId));
  // The last value this field emitted: a different formData came from outside (Discard).
  const emitted = useRef(JSON.stringify(formData));
  useEffect(() => {
    if (JSON.stringify(formData) === emitted.current) return;
    emitted.current = JSON.stringify(formData);
    setRows(rowsOf(formData, nextId));
  }, [formData]);
  const off = disabled || readonly;
  const dupes = duplicateNames(rows);

  function commit(next: Row[]) {
    setRows(next);
    const out = duplicateNames(next).length > 0 ? null : toObject(next);
    emitted.current = JSON.stringify(out);
    onChange(out, fieldPathId.path);
  }
  const patch = (id: number, p: Partial<Row>) => commit(rows.map((r) => (r.id === id ? { ...r, ...p } : r)));

  return (
    <div className="grid gap-2">
      {dupes.length > 0 && (
        <p role="alert" className="text-xs text-failed">
          Duplicate variable name: {dupes.join(', ')}.
        </p>
      )}
      {rows.map((r, i) => (
        <div key={r.id} className="flex flex-wrap items-center gap-1.5">
          <Input aria-label={`Variable ${i + 1} name`} placeholder="Name" className="w-32 font-mono text-xs" value={r.name} disabled={off} onChange={(e) => patch(r.id, { name: e.target.value })} />
          <SegmentedControl
            aria-label={`Variable ${i + 1} source`}
            size="sm"
            value={r.from}
            onChange={(from) => patch(r.id, { from })}
            options={[
              { value: 'json', label: 'json', disabled: off },
              { value: 'header', label: 'header', disabled: off },
              { value: 'cookie', label: 'cookie', disabled: off },
            ]}
          />
          <Input
            aria-label={`Variable ${i + 1} path`}
            placeholder={r.from === 'json' ? '/token' : r.from === 'header' ? 'X-Auth-Token' : 'SESSION'}
            className="min-w-0 flex-1 font-mono text-xs"
            value={r.path}
            disabled={off}
            onChange={(e) => patch(r.id, { path: e.target.value })}
          />
          <IconButton type="button" variant="ghost" size="icon-sm" label={`Remove variable ${i + 1}`} disabled={off} onClick={() => commit(rows.filter((row) => row.id !== r.id))}>
            <X className="size-3.5" aria-hidden />
          </IconButton>
        </div>
      ))}
      <Button type="button" variant="outline" size="sm" className="w-fit" disabled={off || rows.length >= MAX_VARS} onClick={() => commit([...rows, { id: nextId.current++, name: '', from: 'json', path: '' }])}>
        <Plus className="size-3.5" aria-hidden />
        Add variable
      </Button>
    </div>
  );
}
