import { useRef, useState, type ReactElement, type ReactNode } from 'react';
import { Check, ChevronsUpDown, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { cn, keywordFilter } from '@/lib/utils';
import { IconButton } from '@/components/IconButton';
import { TruncatedTip } from '@/components/TruncatedTip';

export type ComboOption = { value: string; label: string; hint?: string; keywords?: string[]; disabled?: boolean; /** MultiCombobox only: options sharing a group render under one heading. */ group?: string };

/** Shared by Combobox and MultiCombobox (B4): a disabled option with a
 * `hint` gets a Tooltip showing it (the same wrap-in-a-tabbable-span
 * pattern ChipSet/SegmentedControl already use for a disabled option with a
 * reason); anything else renders as is. */
export function OptionWithHint({ disabled, hint, children }: { disabled?: boolean; hint?: string; children: ReactElement }): ReactNode {
  if (!disabled || !hint) return children;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span>{children}</span>
      </TooltipTrigger>
      <TooltipContent>{hint}</TooltipContent>
    </Tooltip>
  );
}

/** An option row's text: wraps in full, and the hint drops under the label when both don't fit. */
export function OptionText({ label, hint, mono }: { label: string; hint?: string; mono?: boolean }) {
  return (
    <span className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2">
      <span className={cn('min-w-0 wrap-anywhere', mono && 'font-mono text-xs')}>{label}</span>
      {hint && <span className="ml-auto min-w-0 text-xs wrap-anywhere text-ink-muted">{hint}</span>}
    </span>
  );
}

type Props = {
  id?: string;
  value: string | undefined;
  /** Called with an option's value on select, or `undefined` when the clear action is used (optional lookups). */
  onChange: (value: string | undefined) => void;
  options: ComboOption[];
  placeholder: string;
  emptyText: string;
  footer?: ReactNode;
  disabled?: boolean;
  /** Why it is disabled, shown on hover or focus of the field. */
  disabledReason?: string;
  mono?: boolean;
  /** Show the trailing clear button when a value is picked (default false; opt in for truly optional values). */
  clearable?: boolean;
  /** Typed text that matches no option can be used as the value (letters, digits, . _ -). */
  creatable?: boolean;
  'aria-invalid'?: boolean;
  'aria-label'?: string;
};

const CREATABLE = /^[A-Za-z0-9._-]+$/;

export function Combobox({ id, value, onChange, options, placeholder, emptyText, footer, disabled, disabledReason, mono, clearable = false, creatable = false, ...rest }: Props) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');
  const selected = options.find((o) => o.value === value);
  const typed = search.trim();
  const canCreate = creatable && typed !== '' && !options.some((o) => o.value === typed);
  const typedValid = CREATABLE.test(typed);
  const labelRef = useRef<HTMLSpanElement>(null);
  const shown = selected ? selected.label : creatable && value ? value : undefined;
  return (
    <div data-slot="combobox" className="flex w-full min-w-0 items-center gap-1">
      <Popover
        open={open}
        onOpenChange={(o) => {
          setOpen(o);
          if (!o) setSearch('');
        }}
      >
        <TruncatedTip text={shown ?? placeholder} labelRef={labelRef} listOpen={open} disabled={disabled} mono={mono} reason={disabled ? disabledReason : undefined}>
          <PopoverTrigger asChild>
            <Button
              id={id}
              type="button"
              variant="outline"
              role="combobox"
              aria-expanded={open}
              aria-label={rest['aria-label']}
              aria-invalid={rest['aria-invalid']}
              disabled={disabled}
              className={cn('h-9 min-w-0 flex-1 justify-between bg-field font-normal hover:border-ink-muted hover:bg-field focus-visible:border-primary focus-visible:ring-2 focus-visible:ring-ring/40', mono && 'font-mono text-xs')}
            >
              <span ref={labelRef} className={cn('truncate', shown === undefined && 'text-ink-muted')}>
                {shown ?? placeholder}
              </span>
              <ChevronsUpDown className="size-4 shrink-0 text-ink-muted" aria-hidden />
            </Button>
          </PopoverTrigger>
        </TruncatedTip>
        <PopoverContent align="start" className="w-(--radix-popover-trigger-width) min-w-64 p-0">
          <Command filter={keywordFilter}>
            <CommandInput placeholder="Search" value={creatable ? search : undefined} onValueChange={creatable ? setSearch : undefined} />
            {canCreate && !typedValid && (
              <p role="alert" className="px-3 py-1.5 text-xs text-failed">
                Use letters, digits, dot, dash or underscore.
              </p>
            )}
            <CommandList>
              <CommandEmpty>{emptyText}</CommandEmpty>
              <CommandGroup>
                {options.map((o) => (
                  <OptionWithHint key={o.value} disabled={o.disabled} hint={o.hint}>
                    <CommandItem
                      value={o.value}
                      disabled={o.disabled}
                      keywords={[o.label, ...(o.keywords ?? [])]}
                      className="items-start"
                      onSelect={() => {
                        if (o.disabled) return;
                        onChange(o.value);
                        setOpen(false);
                      }}
                    >
                      <Check className={cn('mt-0.5 size-4', o.value === value ? 'opacity-100' : 'opacity-0')} aria-hidden />
                      <OptionText label={o.label} hint={o.disabled ? undefined : o.hint} mono={mono} />
                    </CommandItem>
                  </OptionWithHint>
                ))}
              </CommandGroup>
              {canCreate && typedValid && (
                <CommandItem
                  value={`__create__${typed}`}
                  forceMount
                  onSelect={() => {
                    onChange(typed);
                    setOpen(false);
                    setSearch('');
                  }}
                >
                  <span className="min-w-0 wrap-anywhere">Use “{typed}”</span>
                </CommandItem>
              )}
            </CommandList>
            {footer && (
              <div className="border-t border-border p-1" onClick={() => setOpen(false)}>
                {footer}
              </div>
            )}
          </Command>
        </PopoverContent>
      </Popover>
      {clearable && (
        // Reserved even when empty, so picking a value never resizes the trigger.
        <span data-slot="clear-slot" className="inline-flex size-8 shrink-0">
          {selected && !disabled && (
            <IconButton type="button" variant="ghost" size="icon-sm" label={`Clear ${rest['aria-label'] ?? placeholder}`} onClick={() => onChange(undefined)}>
              <X className="size-4" aria-hidden />
            </IconButton>
          )}
        </span>
      )}
    </div>
  );
}
