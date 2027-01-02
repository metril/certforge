import { screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderUI } from '@/test/render';
import { ChipSet } from './ChipSet';
import { Combobox } from './Combobox';
import { MultiCombobox } from './MultiCombobox';
import { SegmentedControl } from './SegmentedControl';
import { StableLabel } from './StableLabel';

// jsdom has no layout: these pin the structure that keeps a control's box the
// same whatever its value is.
const options = [{ value: 'a', label: 'Alpha' }];
const noop = () => {};

it('Combobox keeps the clear button slot with and without a value, and fills its container', () => {
  const { container } = renderUI(
    <>
      <Combobox aria-label="Empty" clearable value={undefined} onChange={noop} options={options} placeholder="Pick" emptyText="" />
      <Combobox aria-label="Set" clearable value="a" onChange={noop} options={options} placeholder="Pick" emptyText="" />
    </>,
  );
  const roots = container.querySelectorAll('[data-slot="combobox"]');
  expect(roots).toHaveLength(2);
  for (const root of roots) {
    expect(root).toHaveClass('w-full', 'min-w-0');
    expect(root.querySelector('[data-slot="clear-slot"]')).toHaveClass('size-8', 'shrink-0');
  }
  expect(screen.getAllByRole('button', { name: /^Clear/ })).toHaveLength(1);
});

it('MultiCombobox fills its container', () => {
  renderUI(<MultiCombobox aria-label="Things" value={[]} onChange={noop} options={options} placeholder="Pick" emptyText="" />);
  const trigger = screen.getByRole('combobox', { name: 'Things' });
  expect(trigger).toHaveClass('w-full');
  expect(trigger.parentElement).toHaveClass('w-full', 'min-w-0');
});

it('ChipSet reserves the check on every chip and marks only the selected one', () => {
  renderUI(<ChipSet aria-label="Parts" value={['a']} onChange={noop} options={[...options, { value: 'b', label: 'Beta' }]} />);
  const on = screen.getByRole('button', { name: 'Alpha' });
  const off = screen.getByRole('button', { name: 'Beta' });
  expect(on.querySelectorAll('svg')).toHaveLength(1);
  expect(off.querySelectorAll('svg')).toHaveLength(1);
  expect(off.querySelector('svg')).toHaveClass('opacity-0');
  expect(within(on).getByTestId('chip-check')).not.toHaveClass('opacity-0');
  expect(within(off).queryByTestId('chip-check')).toBeNull();
});

it('SegmentedControl shows selection without changing font weight', () => {
  renderUI(<SegmentedControl aria-label="Mode" value="a" onChange={noop} options={[...options, { value: 'b', label: 'Beta' }]} />);
  const [on, off] = screen.getAllByRole('radio');
  expect(on!.className).toBe(off!.className);
  expect(on!.className).not.toMatch(/data-\[state=on\]:font-/);
  expect(on).toHaveClass('data-[state=on]:ring-primary');
});

it('StableLabel stacks every label and names only the current one', () => {
  renderUI(
    <button type="button">
      <StableLabel labels={['Check again', 'Checking…']} current="Checking…" />
    </button>,
  );
  const button = screen.getByRole('button', { name: 'Checking…' });
  expect(within(button).getByText('Check again')).toHaveClass('invisible', 'col-start-1', 'row-start-1');
  expect(within(button).getByText('Check again')).toHaveAttribute('aria-hidden', 'true');
  expect(within(button).getByText('Checking…')).not.toHaveClass('invisible');
});
