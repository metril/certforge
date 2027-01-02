import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { renderUI } from '@/test/render';
import { Truncate } from './Truncate';

const LONG = 'a-very-long-client-name.internal.example.com';

// jsdom has no layout: fake the widths so the text does or does not overflow.
let cut = true;
beforeEach(() => {
  cut = true;
  vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockImplementation(() => (cut ? 300 : 100));
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(100);
});
afterEach(() => vi.restoreAllMocks());

const link = (
  <Truncate>
    <a href="/x" className="block truncate">
      {LONG}
    </a>
  </Truncate>
);

it('shows a cut-off link in full on hover', async () => {
  const { user } = renderUI(link);
  await user.hover(screen.getByRole('link'));
  expect(await screen.findByRole('tooltip')).toHaveTextContent(LONG);
});

it('keeps the link as the only tab stop, and shows the tip when it is focused', async () => {
  const { user } = renderUI(link);
  await user.tab();
  expect(screen.getByRole('link')).toHaveFocus();
  expect(await screen.findByRole('tooltip')).toHaveTextContent(LONG);
  await user.tab();
  expect(document.body).toHaveFocus();
});

it('gives cut-off text a tab stop', async () => {
  const { user } = renderUI(<Truncate>{LONG}</Truncate>);
  await user.tab();
  expect(document.activeElement).toHaveTextContent(LONG);
  expect(document.activeElement?.tagName).toBe('SPAN');
  expect(await screen.findByRole('tooltip')).toHaveTextContent(LONG);
});

it('adds nothing when the text fits', async () => {
  cut = false;
  const { user } = renderUI(<Truncate>{LONG}</Truncate>);
  await user.tab();
  expect(document.body).toHaveFocus();
  await user.hover(screen.getByText(LONG));
  await new Promise((r) => setTimeout(r, 400));
  expect(screen.queryByRole('tooltip')).toBeNull();
});
