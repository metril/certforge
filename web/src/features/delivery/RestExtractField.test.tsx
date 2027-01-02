import { useState } from 'react';
import { screen } from '@testing-library/react';
import type { RJSFSchema } from '@rjsf/utils';
import { expect, it } from 'vitest';
import { renderUI } from '@/test/render';
import { SchemaForm } from '@/forms/SchemaForm';

const schema = {
  type: 'object',
  properties: {
    extract: {
      type: 'object',
      title: 'Extract',
      additionalProperties: { type: 'object', properties: { from: { type: 'string', enum: ['json', 'header', 'cookie'] }, path: { type: 'string' } } },
    },
  },
} as RJSFSchema;
let latest: Record<string, unknown> = {};

function Harness() {
  const [v, setV] = useState<Record<string, unknown>>({ extract: { token: { from: 'json', path: '/access_token' } } });
  latest = v;
  return <SchemaForm schema={schema} value={v} onChange={setV} />;
}

it('edits rows and emits {name: {from, path}}', async () => {
  const { user } = renderUI(<Harness />);
  expect(screen.getByLabelText('Variable 1 name')).toHaveValue('token');
  await user.click(screen.getByRole('button', { name: 'Add variable' }));
  await user.type(screen.getByLabelText('Variable 2 name'), 'sid');
  await user.click(screen.getAllByRole('radio', { name: 'cookie' })[1]);
  await user.type(screen.getByLabelText('Variable 2 path'), 'SESSION');
  expect(latest.extract).toEqual({ token: { from: 'json', path: '/access_token' }, sid: { from: 'cookie', path: 'SESSION' } });
  await user.click(screen.getByRole('button', { name: 'Remove variable 1' }));
  expect(latest.extract).toEqual({ sid: { from: 'cookie', path: 'SESSION' } });
});

it('a duplicate name shows an error and emits null', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Add variable' }));
  await user.type(screen.getByLabelText('Variable 2 name'), 'token');
  expect(screen.getByRole('alert')).toHaveTextContent('Duplicate variable name: token');
  expect(latest.extract).toBeNull();
});

it('puts the duplicate warning below the rows, so typing never shifts them', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Add variable' }));
  await user.type(screen.getByLabelText('Variable 2 name'), 'token');
  expect(screen.getByLabelText('Variable 2 name').compareDocumentPosition(screen.getByRole('alert'))).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
});
