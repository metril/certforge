import { IconButton } from '@/components/IconButton';
import { useRef, useState } from 'react';
import { Check, ChevronsUpDown, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { cn, keywordFilter } from '@/lib/utils';
import { TruncatedTip } from '@/components/TruncatedTip';
import { OptionText, OptionWithHint, type ComboOption } from './Combobox';

type Props = {
  id?: string;
  value: string[];
  onChange: (value: string[]) => void;
  options: ComboOption[];
  placeholder: string;
  emptyText: string;
  disabled?: boolean;
  /** Overrides the trigger text (default "N selected"). */
  triggerLabel?: (value: string[], labelOf: (v: string) => string) => string;
  /** Hide the removable chips under the trigger (for compact toolbars). */
  hideChips?: boolean;
  'aria-label': string;
};

/** design.md Controls: "multi-lookups render selected items as removable
 * chips". The popover stays open while picking; selection order is kept. */
export function MultiCombobox({ id, value, onChange, options, placeholder, emptyText, disabled, triggerLabel, hideChips, ...rest }: Props) {
  const [open, setOpen] = useState(false);
  const labelOf = (v: string) => options.find((o) => o.value === v)?.label ?? v;
  const groups: { label?: string; options: ComboOption[] }[] = [];
  for (const o of options) {
    const last = groups[groups.length - 1];
    if (last && last.label === o.group) last.options.push(o);
    else groups.push({ label: o.group, options: [o] });
  }
  const toggle = (v: string) => onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v]);
  const labelRef = useRef<HTMLSpanElement>(null);
  const shown = value.length ? (triggerLabel ? triggerLabel(value, labelOf) : `${value.length} selected`) : placeholder;
  return (
    <div className="grid w-full min-w-0 gap-2">
      <Popover open={open} onOpenChange={setOpen}>
        <TruncatedTip text={shown} labelRef={labelRef} listOpen={open} disabled={disabled}>
          <PopoverTrigger asChild>
            <Button
              id={id}
              type="button"
              variant="outline"
              role="combobox"
              aria-expanded={open}
              aria-label={rest['aria-label']}
              disabled={disabled}
              className="h-9 w-full min-w-0 justify-between bg-field font-normal hover:border-ink-muted hover:bg-field focus-visible:border-primary focus-visible:ring-2 focus-visible:ring-ring/40"
            >
              <span ref={labelRef} className={cn('truncate', value.length === 0 && 'text-ink-muted')}>
                {shown}
              </span>
              <ChevronsUpDown className="size-4 shrink-0 text-ink-muted" aria-hidden />
            </Button>
          </PopoverTrigger>
        </TruncatedTip>
        <PopoverContent align="start" className="w-(--radix-popover-trigger-width) min-w-64 p-0">
          <Command filter={keywordFilter}>
            <CommandInput placeholder="Search" />
            <CommandList>
              <CommandEmpty>{emptyText}</CommandEmpty>
              {groups.map((g, gi) => (
                <CommandGroup key={gi} heading={g.label}>
                {g.options.map((o) => (
                  <OptionWithHint key={o.value} disabled={o.disabled} hint={o.hint}>
                    <CommandItem
                      value={o.value}
                      disabled={o.disabled}
                      keywords={[o.label, ...(o.keywords ?? [])]}
                      className="items-start"
                      onSelect={() => {
                        if (o.disabled) return;
                        toggle(o.value);
                      }}
                    >
                      <Check className={cn('mt-0.5 size-4', value.includes(o.value) ? 'opacity-100' : 'opacity-0')} aria-hidden />
                      <OptionText label={o.label} hint={o.disabled ? undefined : o.hint} />
                    </CommandItem>
                  </OptionWithHint>
                ))}
                </CommandGroup>
              ))}
            </CommandList>
          </Command>
        </PopoverContent>
      </Popover>
      {!hideChips && value.length > 0 && (
        <ul aria-label={`Selected ${rest['aria-label'].toLowerCase()}`} className="flex flex-wrap gap-1.5">
          {value.map((v) => (
            <li key={v} className="inline-flex min-h-7 max-w-full min-w-0 items-center gap-1 rounded-sm border border-primary bg-primary pl-2 pr-0.5 text-sm text-on-primary">
              <Check className="size-3.5 shrink-0" aria-hidden />
              <span className="min-w-0 wrap-anywhere">{labelOf(v)}</span>
              <IconButton
                type="button"
                variant="ghost"
                size="icon-xs"
                label={`Remove ${labelOf(v)}`}
                disabled={disabled}
                className="size-6 shrink-0 rounded-sm hover:bg-on-primary/20 hover:text-current"
                onClick={() => onChange(value.filter((x) => x !== v))}
              >
                <X className="size-3.5" aria-hidden />
              </IconButton>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
