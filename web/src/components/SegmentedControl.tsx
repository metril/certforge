import type { ReactNode } from 'react';
import { ToggleGroup } from 'radix-ui';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';

export type SegmentOption<T extends string> = { value: T; label: ReactNode; disabled?: boolean; hint?: string };

type Props<T extends string> = {
  value: T;
  onChange: (value: T) => void;
  options: SegmentOption<T>[];
  'aria-label': string;
  id?: string;
  size?: 'sm' | 'md';
};

/** Selection is color and ring only: a heavier font would resize the item. */
export function SegmentedControl<T extends string>({ value, onChange, options, id, size = 'md', ...rest }: Props<T>) {
  // Items plus the track's 6px of padding and border match a 32px or 36px field.
  const itemH = size === 'sm' ? 'h-6.5' : 'h-7.5';
  return (
    <ToggleGroup.Root
      id={id}
      type="single"
      value={value}
      onValueChange={(v) => {
        if (v) onChange(v as T);
      }}
      aria-label={rest['aria-label']}
      className={cn('inline-flex w-fit max-w-full flex-wrap items-center gap-0.5 rounded-md border border-border bg-subtle p-0.5', size === 'sm' ? 'min-h-8' : 'min-h-9')}
    >
      {options.map((o) => {
        const item = (
          <ToggleGroup.Item
            key={o.value}
            value={o.value}
            disabled={o.disabled}
            className={cn(
              'inline-flex items-center gap-1.5 whitespace-nowrap rounded-sm px-3 text-sm text-ink-muted transition-colors [&_svg]:shrink-0',
              itemH,
              'hover:text-ink disabled:cursor-not-allowed disabled:opacity-50',
              'data-[state=on]:bg-selected data-[state=on]:text-primary data-[state=on]:ring-1 data-[state=on]:ring-primary',
            )}
          >
            {o.label}
          </ToggleGroup.Item>
        );
        if (!o.hint) return item;
        return (
          <Tooltip key={o.value}>
            <TooltipTrigger asChild>
              <span tabIndex={o.disabled ? 0 : -1} className={cn('inline-flex', itemH)}>
                {item}
              </span>
            </TooltipTrigger>
            <TooltipContent>{o.hint}</TooltipContent>
          </Tooltip>
        );
      })}
    </ToggleGroup.Root>
  );
}
