import { useId, type ReactNode } from 'react';
import { HelpTip } from '@/components/HelpTip';
import type { HelpKey } from '@/lib/help';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';

export type FilterToolbarProps = {
  /** The labelled controls (`FilterField`s), left-aligned. */
  children: ReactNode;
  /** Active-filter count; the Clear button shows only when > 0 (its space is
   * always kept, so the bar never reflows when a filter is picked). */
  activeFilters?: number;
  onClear?: () => void;
  /** Extra trailing content beside Clear (e.g. SavedViews), pushed right. */
  trailing?: ReactNode;
};

/** Kept in the layout while inactive, but out of sight, focus and the
 * accessibility tree. */
export function ClearFilters({ active, onClear }: { active: boolean; onClear: () => void }) {
  return (
    <Button variant="ghost" size="sm" className={cn(!active && 'invisible')} aria-hidden={active ? undefined : true} tabIndex={active ? undefined : -1} onClick={onClear}>
      Clear filters
    </Button>
  );
}

/** A full-width bar that frames a list page's filter controls. */
export function FilterToolbar({ children, activeFilters = 0, onClear, trailing }: FilterToolbarProps) {
  return (
    <div role="search" aria-label="Filters" className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-border bg-subtle px-3 py-2">
      {children}
      {(onClear || trailing) && (
        <div className="ml-auto flex items-center gap-2">
          {onClear && <ClearFilters active={activeFilters > 0} onClear={onClear} />}
          {trailing}
        </div>
      )}
    </div>
  );
}

/** An inline label to the left of one control; controls inside are h-8. */
export function FilterField({ label, help, children }: { label: string; help?: HelpKey; children: ReactNode }) {
  const id = useId();
  return (
    <div className="flex items-center gap-2 [&_[role=combobox]]:h-8 [&_[role=group]]:min-h-8 [&_[role=group]]:p-[3px] [&_[role=radio]]:h-6 [&_input]:h-8">
      <span className="flex items-center gap-1 text-xs text-ink-muted">
        <span id={id}>{label}</span>
        {help && <HelpTip id={help} />}
      </span>
      <div role="group" aria-labelledby={id} className="contents">
        {children}
      </div>
    </div>
  );
}
