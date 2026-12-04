import { useState } from 'react';
import { screen, within } from '@testing-library/react';
import type { ErrorSchema, RJSFSchema } from '@rjsf/utils';
import { expect, it } from 'vitest';
import { renderUI } from '@/test/render';
import { SchemaForm } from '../SchemaForm';

const str = { type: 'string' };
const strMap = { type: 'object', additionalProperties: { type: 'string' } };
const schema = {
  type: 'object',
  properties: {
    steps: {
      type: 'array',
      title: 'Steps',
      description: 'Run in order.',
      minItems: 1,
      maxItems: 10,
      items: {
        type: 'object',
        required: ['name', 'role', 'method', 'path'],
        'x-order': ['name', 'role', 'method', 'path', 'query', 'headers', 'bodyType', 'body', 'form', 'parts', 'expectedStatus', 'successPointer', 'extract', 'certificatePointer', 'fingerprintPointer'],
        properties: {
          name: { ...str, title: 'Name' },
          role: { ...str, enum: ['call', 'deploy', 'check'], default: 'call', title: 'Role' },
          method: { ...str, enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], default: 'GET', title: 'Method' },
          path: { ...str, title: 'Path' },
          query: { ...strMap, title: 'Query' },
          headers: { ...strMap, title: 'Headers' },
          bodyType: { ...str, enum: ['none', 'json', 'form', 'multipart', 'raw'], default: 'none', title: 'Body type' },
          body: { ...str, format: 'textarea', title: 'Body' },
          form: { ...strMap, title: 'Form fields' },
          parts: { type: 'array', title: 'Multipart parts', items: { type: 'object', properties: { name: { ...str, title: 'Name' }, value: { ...str, title: 'Value' } } } },
          expectedStatus: { type: 'object', title: 'Expected status', properties: { min: { type: 'integer', title: 'Min' }, max: { type: 'integer', title: 'Max' } } },
          successPointer: { ...str, title: 'Success pointer' },
          extract: {
            type: 'object',
            title: 'Extract',
            additionalProperties: { type: 'object', properties: { from: { ...str, enum: ['json', 'header', 'cookie'] }, path: str } },
          },
          certificatePointer: { ...str, title: 'Certificate pointer' },
          fingerprintPointer: { ...str, title: 'Fingerprint pointer' },
        },
      },
    },
  },
} as unknown as RJSFSchema;

type Step = Record<string, unknown>;
const initial: Step[] = [
  { name: 'login', role: 'call', method: 'POST', path: '/login', headers: { 'X-One': '1' } },
  { name: 'upload', role: 'deploy', method: 'PUT', path: '/cert', bodyType: 'json', body: '{}' },
  { name: 'verify', role: 'check', method: 'GET', path: '/v' },
];
let latest: Step[] = [];

function Harness({ steps = initial, errors }: { steps?: Step[]; errors?: ErrorSchema }) {
  const [v, setV] = useState<Record<string, unknown>>({ steps });
  latest = v.steps as Step[];
  return <SchemaForm schema={schema} value={v} onChange={setV} extraErrors={errors} />;
}

const header = (n: number) => screen.getByRole('button', { name: new RegExp(`^#${n}(?!\\d)`) });

it('shows role badge, method and path in a collapsed card header', () => {
  renderUI(<Harness />);
  const h = header(1);
  expect(within(h).getByText('call')).toBeInTheDocument();
  expect(within(h).getByText('POST')).toBeInTheDocument();
  expect(within(h).getByText('/login')).toBeInTheDocument();
  expect(screen.queryByDisplayValue('login')).not.toBeInTheDocument();
});

it('toggles on header click, but not on the move and remove buttons', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(header(1));
  expect(screen.getByDisplayValue('login')).toBeInTheDocument();
  await user.click(header(1));
  expect(screen.queryByDisplayValue('login')).not.toBeInTheDocument();
  await user.click(screen.getAllByRole('button', { name: 'Move step down' })[0]);
  expect(screen.queryByDisplayValue('upload')).not.toBeInTheDocument();
  expect(screen.queryByDisplayValue('login')).not.toBeInTheDocument();
});

it('moves a step with its nested headers, and removes one', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(screen.getAllByRole('button', { name: 'Move step down' })[0]);
  expect(latest.map((s) => s.name)).toEqual(['upload', 'login', 'verify']);
  expect(latest[1].headers).toEqual({ 'X-One': '1' });
  await user.click(screen.getAllByRole('button', { name: 'Move step up' })[0]);
  expect(latest.map((s) => s.name)).toEqual(['login', 'upload', 'verify']);
  await user.click(screen.getAllByRole('button', { name: 'Remove step' })[0]);
  expect(latest.map((s) => s.name)).toEqual(['upload', 'verify']);
});

it('Add appends a default step and opens it; disabled at 10 steps', async () => {
  const { user, unmount } = renderUI(<Harness />);
  await user.click(screen.getByRole('button', { name: 'Add step' }));
  expect(latest).toHaveLength(4);
  expect(latest[3]).toMatchObject({ role: 'call', method: 'GET' });
  expect(screen.getByLabelText('Path')).toHaveValue('');
  unmount();
  renderUI(<Harness steps={Array.from({ length: 10 }, (_, i) => ({ name: `s${i}`, role: 'call', method: 'GET', path: `/p${i}` }))} />);
  expect(screen.getByRole('button', { name: 'Add step' })).toBeDisabled();
});

it('shows body fields by body type', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(header(2));
  expect(screen.getByLabelText('Body')).toBeInTheDocument();
  expect(screen.queryByText('Form fields')).not.toBeInTheDocument();
  expect(screen.queryByText('Multipart parts')).not.toBeInTheDocument();
  await user.click(screen.getByRole('radio', { name: 'form' }));
  expect(screen.queryByLabelText('Body')).not.toBeInTheDocument();
  expect(screen.getByText('Form fields')).toBeInTheDocument();
  await user.click(screen.getByRole('radio', { name: 'multipart' }));
  expect(screen.getByText('Multipart parts')).toBeInTheDocument();
  expect(screen.queryByText('Form fields')).not.toBeInTheDocument();
  await user.click(screen.getByRole('radio', { name: 'none' }));
  expect(screen.queryByText('Multipart parts')).not.toBeInTheDocument();
});

it('shows pointer fields only for check steps', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(header(1));
  expect(screen.queryByLabelText('Certificate pointer')).not.toBeInTheDocument();
  await user.click(header(3));
  expect(screen.getByLabelText('Certificate pointer')).toBeInTheDocument();
  expect(screen.getByLabelText('Fingerprint pointer')).toBeInTheDocument();
});

it('flags an error inside a collapsed step and opens the card', () => {
  const errors = { steps: { 1: { path: { __errors: ['must start with /'] } } } } as unknown as ErrorSchema;
  renderUI(<Harness errors={errors} />);
  expect(within(header(2)).getByLabelText('Step has errors')).toBeInTheDocument();
  expect(screen.getByText('must start with /')).toBeInTheDocument();
  expect(within(header(1)).queryByLabelText('Step has errors')).not.toBeInTheDocument();
});

it('renders no checkboxes', async () => {
  const { user, container } = renderUI(<Harness />);
  await user.click(header(2));
  expect(container.querySelectorAll('input[type="checkbox"], input[type="radio"]')).toHaveLength(0);
});
