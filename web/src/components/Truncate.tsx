import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { overflows } from '@/lib/overflows';
import { cn } from '@/lib/utils';

// A child such as a `truncate` link is what gets cut; bare text is cut by the wrapper.
const isCut = (el: HTMLElement) => overflows(el) || overflows(el.firstElementChild);

/** One line of text or a link, with the full text in a tooltip on hover or
 * keyboard focus only when it is cut off. A link stays the focusable element;
 * bare text gets a tab stop only when cut. Do not put a Tooltip inside or
 * around it: the outer one closes this one. */
export function Truncate({ children, className }: { children: ReactNode; className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const [tip, setTip] = useState<string | null>(null);
  const [focusable, setFocusable] = useState(false);
  useLayoutEffect(() => {
    const el = ref.current!;
    const measure = () => setFocusable(isCut(el) && !el.querySelector('a[href], button, [tabindex]'));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, [children]);
  return (
    <Tooltip open={tip !== null} onOpenChange={(o) => setTip(o && isCut(ref.current!) ? (ref.current!.textContent ?? '') : null)}>
      <TooltipTrigger asChild>
        {/* The inset outline and ring keep a link's focus mark from being clipped. */}
        <span ref={ref} tabIndex={focusable ? 0 : undefined} className={cn('block min-w-0 truncate focus-visible:-outline-offset-2 [&_:focus-visible]:-outline-offset-2 [&_:focus-visible]:ring-inset', className)}>
          {children}
        </span>
      </TooltipTrigger>
      <TooltipContent side="top" className="max-w-[min(24rem,80vw)] wrap-anywhere">
        {tip}
      </TooltipContent>
    </Tooltip>
  );
}
