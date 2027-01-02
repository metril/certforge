import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';

const overflows = (el: HTMLElement | null) => !!el && el.scrollWidth > el.clientWidth;

type Props = {
  /** The full text of the trigger's label. */
  text: string;
  /** The label element that may be cut off. */
  labelRef: RefObject<HTMLElement | null>;
  listOpen: boolean;
  disabled?: boolean;
  mono?: boolean;
  /** Why the field is disabled; shown in the same tip, cut off or not. */
  reason?: string;
  /** The dropdown's trigger. */
  children: ReactNode;
};

/** Shows a dropdown trigger's full value on hover or focus, only while the
 * label is cut off and the list is closed, plus why it is disabled. Do not
 * wrap the dropdown in another Tooltip: the outer one closes this one. */
export function TruncatedTip({ text, labelRef, listOpen, disabled, mono, reason, children }: Props) {
  const [tip, setTip] = useState(false);
  const [focusable, setFocusable] = useState(false);
  const [cut, setCut] = useState(false);
  // Set when the list closes, so focus returning to the trigger stays quiet.
  const quiet = useRef(false);
  const wasOpen = useRef(listOpen);
  useEffect(() => {
    if (listOpen) setTip(false);
    else if (wasOpen.current) quiet.current = true;
    wasOpen.current = listOpen;
  }, [listOpen]);
  // A disabled button gets no focus, so the wrapper takes it when there is something to read.
  useLayoutEffect(() => setFocusable(!!disabled && (!!reason || overflows(labelRef.current))), [disabled, labelRef, text, reason]);
  const wake = () => {
    quiet.current = false;
  };
  return (
    <Tooltip
      open={tip && !listOpen}
      onOpenChange={(o) => {
        const over = overflows(labelRef.current);
        setCut(over);
        setTip(o && !listOpen && !quiet.current && (over || !!reason));
      }}
    >
      <TooltipTrigger asChild>
        <span className="flex w-full min-w-0 flex-1 rounded-md" tabIndex={focusable ? 0 : undefined} onBlur={wake} onPointerEnter={wake} onPointerLeave={wake}>
          {children}
        </span>
      </TooltipTrigger>
      <TooltipContent side="top" className={cn('max-w-[min(24rem,80vw)] break-words wrap-anywhere', mono && 'font-mono')}>
        {reason && <p className="font-sans">{reason}</p>}
        {cut && <p>{text}</p>}
      </TooltipContent>
    </Tooltip>
  );
}
