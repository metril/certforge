import { useState } from 'react';
import { act, screen } from '@testing-library/react';
import type { RJSFSchema } from '@rjsf/utils';
import { describe, expect, it } from 'vitest';
import { renderUI } from '@/test/render';
import { SchemaForm } from '@/forms/SchemaForm';
import { stripSecretDefaults } from '@/lib/secretForm';
import { restSchema, sshSchema } from '@/test/fixtures';

// Regression: the API alphabetizes schema properties, so RJSF hands row
// values back with their keys in another order than the custom field emitted.
// Reading that as an outside change rebuilt the rows and dropped focus after
// every keystroke.
let latest: Record<string, unknown> = {};
let replace: (v: Record<string, unknown>) => void = () => {};

function Harness({ schema, init }: { schema: RJSFSchema; init: Record<string, unknown> }) {
  const [v, setV] = useState(init);
  latest = v;
  replace = setV;
  return <SchemaForm schema={schema} value={v} onChange={setV} columns={2} />;
}

const ssh = stripSecretDefaults(sshSchema.schema as RJSFSchema);
const rest = stripSecretDefaults(restSchema.schema as unknown as RJSFSchema);
const file = { path: '/a', content: 'key', mode: '0600' };
const step = { name: 's', role: 'check', method: 'POST', path: '', bodyType: 'form', form: { k: 'v' }, query: { q: '1' }, headers: { H: 'v' }, extract: { x: { from: 'json', path: '/a' } } };
const restValue = { url: 'https://x', steps: [step] };

describe.each([
  ['ssh path, new', ssh, {}, 'File 1 remote path'],
  ['ssh mode, new', ssh, {}, 'File 1 mode'],
  ['ssh path, edit', ssh, { files: [file] }, 'File 1 remote path'],
  ['ssh path, edit with no mode', ssh, { files: [{ path: '/a', content: 'key' }] }, 'File 1 remote path'],
  ['rest extract name', rest, restValue, 'Variable 1 name'],
  ['rest extract path', rest, restValue, 'Variable 1 path'],
  ['rest header name', rest, restValue, 'Header 1 name'],
  ['rest query value', rest, restValue, 'Parameter 1 value'],
  ['rest form value', rest, restValue, 'Field 1 value'],
])('%s', (_name, schema, init, label) => {
  it('keeps the same focused input while typing', async () => {
    const { user } = renderUI(<Harness schema={schema} init={init} />);
    const input = screen.getAllByLabelText<HTMLInputElement>(label)[0]!;
    await user.clear(input);
    await user.type(input, 'abcd');
    expect(input).toBeInTheDocument();
    expect(input).toHaveFocus();
    expect(input).toHaveValue('abcd');
  });
});

it('a real outside change still resets the rows', async () => {
  const { user } = renderUI(<Harness schema={ssh} init={{ files: [file] }} />);
  await user.type(screen.getByLabelText('File 1 remote path'), 'bc');
  act(() => replace({ files: [file] }));
  expect(screen.getByLabelText('File 1 remote path')).toHaveValue('/a');
  expect(latest.files).toEqual([file]);
});
