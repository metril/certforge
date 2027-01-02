import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderUI } from '@/test/render';
import { Dialog, DialogContent, DialogDescription, DialogTitle } from './dialog';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from './dropdown-menu';
import { Popover, PopoverContent, PopoverTrigger } from './popover';

// jsdom has no exit animation: content unmounts at once and Radix returns
// focus from a timeout. Acting before that timer runs is the slow animation.
const returnFocus = () => act(() => new Promise((r) => setTimeout(r, 20)));

function List({ name }: { name: string }) {
  return (
    <Popover>
      <PopoverTrigger>{name}</PopoverTrigger>
      <PopoverContent>
        <button type="button">{name} item</button>
      </PopoverContent>
    </Popover>
  );
}

const trigger = (name: string) => screen.getByRole('button', { name });

it('returns focus to the trigger after Escape', async () => {
  const { user } = renderUI(<List name="first" />);
  await user.click(trigger('first'));
  await user.keyboard('{Escape}');
  await waitFor(() => expect(trigger('first')).toHaveFocus());
});

it('still returns focus inside a dialog, which parks it on itself first', async () => {
  const { user } = renderUI(
    <Dialog open>
      <DialogContent>
        <DialogTitle>t</DialogTitle>
        <DialogDescription>d</DialogDescription>
        <List name="first" />
      </DialogContent>
    </Dialog>,
  );
  await user.click(trigger('first'));
  await user.keyboard('{Escape}');
  await waitFor(() => expect(trigger('first')).toHaveFocus());
});

it('leaves a second popover open when the first has not finished closing', async () => {
  const { user } = renderUI(
    <>
      <List name="first" />
      <List name="second" />
    </>,
  );
  await user.click(trigger('first'));
  fireEvent.keyDown(trigger('first item'), { key: 'Escape' });
  fireEvent.click(trigger('second'));
  await returnFocus();
  expect(screen.getByRole('button', { name: 'second item' })).toHaveFocus();
});

it('does the same for a dropdown menu', async () => {
  const { user } = renderUI(
    <>
      <DropdownMenu>
        <DropdownMenuTrigger>menu</DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuItem>menu item</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <List name="second" />
    </>,
  );
  await user.click(trigger('menu'));
  fireEvent.click(screen.getByRole('menuitem', { name: 'menu item' }));
  fireEvent.click(screen.getByText('second'));
  await returnFocus();
  expect(screen.getByRole('button', { name: 'second item' })).toHaveFocus();
});

it("runs the caller's handler, and respects its preventDefault", async () => {
  let ran = false;
  const { user } = renderUI(
    <Popover>
      <PopoverTrigger>own</PopoverTrigger>
      <PopoverContent
        onCloseAutoFocus={(e) => {
          ran = true;
          e.preventDefault();
        }}
      >
        x
      </PopoverContent>
    </Popover>,
  );
  await user.click(trigger('own'));
  await user.keyboard('{Escape}');
  await returnFocus();
  expect(ran).toBe(true);
  expect(trigger('own')).not.toHaveFocus();
});
