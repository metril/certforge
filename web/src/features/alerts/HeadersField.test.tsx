import { useState } from 'react';
import { screen } from '@testing-library/react';
import type { RJSFSchema } from '@rjsf/utils';
import { expect, it } from 'vitest';
import { renderUI } from '@/test/render';
import { SchemaForm } from '@/forms/SchemaForm';

const schema = { type: 'object', properties: { query: { type: 'object', title: 'Query', additionalProperties: { type: 'string' } } } } as RJSFSchema;
let latest: Record<string, unknown> = {};

function Harness() {
  const [v, setV] = useState<Record<string, unknown>>({ query: { a: '1' } });
  latest = v;
  return (
    <>
      <SchemaForm schema={schema} value={v} onChange={setV} />
      <button type="button" onClick={() => setV({ query: { z: '9' } })}>
        Discard
      </button>
    </>
  );
}

it('uses the uiSchema add label and noun, and case-sensitive names may differ by case', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Add parameter' }));
  await user.type(screen.getByLabelText('Parameter 2 name'), 'A');
  await user.type(screen.getByLabelText('Parameter 2 value'), '2');
  expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  expect(latest.query).toEqual({ a: '1', A: '2' });
});

it('an exact duplicate name is rejected and emits null', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Add parameter' }));
  await user.type(screen.getByLabelText('Parameter 2 name'), 'a');
  expect(screen.getByRole('alert')).toHaveTextContent('Duplicate parameter name: a');
  expect(latest.query).toBeNull();
});

it('an external reset (Discard) replaces the rows', async () => {
  const { user } = renderUI(<Harness />);
  expect(screen.getByLabelText('Parameter 1 name')).toHaveValue('a');
  await user.click(screen.getByRole('button', { name: 'Discard' }));
  expect(screen.getByLabelText('Parameter 1 name')).toHaveValue('z');
});

it('puts the duplicate warning below the rows, so typing never shifts them', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Add parameter' }));
  await user.type(screen.getByLabelText('Parameter 2 name'), 'a');
  expect(screen.getByLabelText('Parameter 2 name').compareDocumentPosition(screen.getByRole('alert'))).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
});
