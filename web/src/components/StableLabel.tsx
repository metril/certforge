import { cn } from '@/lib/utils';

/** A button label that changes while mounted ("Save" / "Saving…"): every
 * variant sits in one grid cell, so the button is always as wide as the longest
 * and never moves its neighbors. Only `current` is visible and named. */
export function StableLabel({ labels, current }: { labels: string[]; current: string }) {
  return (
    <span className="inline-grid justify-items-center">
      {labels.map((label) => (
        <span key={label} aria-hidden={label === current ? undefined : true} className={cn('col-start-1 row-start-1', label !== current && 'invisible')}>
          {label}
        </span>
      ))}
    </span>
  );
}
