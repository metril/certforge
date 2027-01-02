import { useState } from 'react';
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { renderUI } from '@/test/render';
import { Combobox } from './Combobox';
import { MultiCombobox } from './MultiCombobox';

const LONG = 'a-very-long-certificate-name.internal.example.com';

// jsdom has no layout: fake the widths so a label does or does not overflow.
let overflow = true;
beforeEach(() => {
  overflow = true;
  vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockImplementation(() => (overflow ? 300 : 100));
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(100);
});
afterEach(() => vi.restoreAllMocks());

const options = [
  { value: 'a', label: LONG, hint: 'ACME' },
  { value: 'b', label: 'api' },
];

function Harness({ disabled }: { disabled?: boolean }) {
  const [v, setV] = useState<string | undefined>('a');
  return <Combobox aria-label="Certificate" value={v} onChange={setV} options={options} placeholder="Pick" emptyText="None" disabled={disabled} />;
}

const trigger = () => screen.getByRole('combobox', { name: 'Certificate' });

it('shows the full value of a cut-off field on hover', async () => {
  const { user } = renderUI(<Harness />);
  await user.hover(trigger());
  expect(await screen.findByRole('tooltip')).toHaveTextContent(LONG);
});

it('shows it on keyboard focus', async () => {
  const { user } = renderUI(<Harness />);
  await user.tab();
  expect(trigger()).toHaveFocus();
  expect(await screen.findByRole('tooltip')).toHaveTextContent(LONG);
});

it('shows nothing when the value fits', async () => {
  overflow = false;
  const { user } = renderUI(<Harness />);
  await user.hover(trigger());
  await user.tab();
  await new Promise((r) => setTimeout(r, 400));
  expect(screen.queryByRole('tooltip')).toBeNull();
});

it('shows nothing while the list is open, or when focus returns after picking', async () => {
  const { user } = renderUI(<Harness />);
  await user.click(trigger());
  expect(trigger()).toHaveAttribute('aria-expanded', 'true');
  expect(screen.queryByRole('tooltip')).toBeNull();
  await user.keyboard('{Enter}');
  await vi.waitFor(() => expect(trigger()).toHaveFocus());
  await new Promise((r) => setTimeout(r, 400));
  expect(screen.queryByRole('tooltip')).toBeNull();
});

it('keeps a cut-off disabled field readable by keyboard', async () => {
  const { user } = renderUI(<Harness disabled />);
  await user.tab();
  expect(trigger().parentElement).toHaveFocus();
  expect(await screen.findByRole('tooltip')).toHaveTextContent(LONG);
});

it('adds no tab stop for a disabled field whose value fits', async () => {
  overflow = false;
  const { user } = renderUI(<Harness disabled />);
  await user.tab();
  expect(document.body).toHaveFocus();
});

it('covers the multi-select trigger', async () => {
  const { user } = renderUI(<MultiCombobox aria-label="Names" value={['a']} onChange={() => {}} options={options} placeholder="Pick" emptyText="None" triggerLabel={() => LONG} />);
  await user.hover(screen.getByRole('combobox', { name: 'Names' }));
  expect(await screen.findByRole('tooltip')).toHaveTextContent(LONG);
});

it('wraps long options, hints and chips instead of cutting them off', async () => {
  const { user } = renderUI(<MultiCombobox aria-label="Names" value={['a']} onChange={() => {}} options={options} placeholder="Pick" emptyText="None" />);
  expect(screen.getByRole('list', { name: 'Selected names' }).querySelector('.truncate')).toBeNull();
  await user.click(screen.getByRole('combobox', { name: 'Names' }));
  expect(screen.getByRole('option', { name: new RegExp(LONG) }).querySelector('.truncate')).toBeNull();
});

// A second Tooltip around the field would close this one, so the reason shares it.
it('shows why a field is disabled and its full value in one tip, by keyboard', async () => {
  const { user } = renderUI(<Combobox aria-label="Credential" value="a" onChange={() => {}} options={options} placeholder="Pick" emptyText="None" disabled disabledReason="Needs a permission" />);
  await user.tab();
  const tip = await screen.findByRole('tooltip');
  expect(tip).toHaveTextContent('Needs a permission');
  expect(tip).toHaveTextContent(LONG);
});

it('shows the reason alone when the value fits', async () => {
  overflow = false;
  const { user } = renderUI(<Combobox aria-label="Credential" value="a" onChange={() => {}} options={options} placeholder="Pick" emptyText="None" disabled disabledReason="Needs a permission" />);
  await user.hover(screen.getByRole('combobox', { name: 'Credential' }).parentElement!);
  expect(await screen.findByRole('tooltip')).toHaveTextContent(/^Needs a permission$/);
});
