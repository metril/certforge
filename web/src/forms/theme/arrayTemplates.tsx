import { createContext, useContext, useEffect, useState, type ReactElement } from 'react';
import { ArrowDown, ArrowUp, ChevronRight, CircleAlert, Plus, X } from 'lucide-react';
import type { ArrayFieldItemTemplateProps, ArrayFieldTemplateProps, ObjectFieldTemplateProps } from '@rjsf/utils';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { HelpTip } from '@/components/HelpTip';
import { IconButton } from '@/components/IconButton';
import { cn } from '@/lib/utils';

type Step = { role?: string; method?: string; path?: string; bodyType?: string };
type Ctx = { data: Step[]; errors: boolean[] };
const StepsContext = createContext<Ctx>({ data: [], errors: [] });

// Whether an RJSF errorSchema carries any message anywhere below it.
function hasErrors(es: unknown): boolean {
  if (typeof es !== 'object' || es === null) return false;
  const e = es as { __errors?: unknown[] } & Record<string, unknown>;
  if (Array.isArray(e.__errors) && e.__errors.length > 0) return true;
  return Object.entries(e).some(([k, v]) => k !== '__errors' && hasErrors(v));
}

/** ArrayFieldTemplate for the REST target's `steps`: a stack of collapsible cards and an Add step button. */
export function StepCards({ items, canAdd, onAddClick, formData, schema, disabled, readonly }: ArrayFieldTemplateProps) {
  const ctx: Ctx = {
    data: Array.isArray(formData) ? (formData as Step[]) : [],
    errors: items.map((el) => hasErrors((el as ReactElement<{ itemErrorSchema?: unknown }>).props.itemErrorSchema)),
  };
  return (
    <div className="grid gap-2">
      <div className="flex items-center gap-1.5">
        <span className="text-sm font-medium">{schema.title ?? 'Steps'}</span>
        {schema.description && <HelpTip text={schema.description} />}
      </div>
      <StepsContext.Provider value={ctx}>{items}</StepsContext.Provider>
      <Button type="button" variant="outline" size="sm" className="w-fit" disabled={!canAdd || disabled || readonly} onClick={onAddClick}>
        <Plus className="size-3.5" aria-hidden />
        Add step
      </Button>
    </div>
  );
}

const ROLE_VARIANT = { deploy: 'default', check: 'secondary', call: 'outline' } as const;

/** ArrayFieldItemTemplate for one step: a collapsible card whose header summarizes the step. */
export function StepCard({ children, buttonsProps, index }: ArrayFieldItemTemplateProps) {
  const { data, errors } = useContext(StepsContext);
  const step = data[index] ?? {};
  const failed = errors[index] === true;
  const [open, setOpen] = useState(() => !step.path || failed);
  useEffect(() => {
    if (failed) setOpen(true);
  }, [failed]);
  const { hasMoveUp, hasMoveDown, hasRemove, onMoveUpItem, onMoveDownItem, onRemoveItem, disabled, readonly } = buttonsProps;
  const off = disabled || readonly;
  const role = (step.role ?? 'call') as keyof typeof ROLE_VARIANT;
  return (
    <Collapsible open={open} onOpenChange={setOpen} className="rounded-md border border-border bg-card">
      <div className="flex items-center gap-1 pr-1">
        <CollapsibleTrigger asChild>
          <button type="button" className="flex min-w-0 flex-1 items-center gap-2 rounded-md px-3 py-2 text-left text-sm hover:bg-subtle">
            <ChevronRight className={cn('size-4 shrink-0 text-ink-muted transition-transform', open && 'rotate-90')} aria-hidden />
            <span className="text-ink-muted">#{index + 1}</span>
            <Badge variant={ROLE_VARIANT[role] ?? 'outline'}>{role}</Badge>
            <span className="font-mono text-xs">{step.method ?? 'GET'}</span>
            <span className="min-w-0 truncate font-mono text-xs text-ink-muted">{step.path}</span>
            {failed && <CircleAlert className="size-4 shrink-0 text-failed" aria-label="Step has errors" />}
          </button>
        </CollapsibleTrigger>
        {hasMoveUp && (
          <IconButton type="button" variant="ghost" size="icon-sm" label="Move step up" disabled={off} onClick={onMoveUpItem}>
            <ArrowUp className="size-3.5" aria-hidden />
          </IconButton>
        )}
        {hasMoveDown && (
          <IconButton type="button" variant="ghost" size="icon-sm" label="Move step down" disabled={off} onClick={onMoveDownItem}>
            <ArrowDown className="size-3.5" aria-hidden />
          </IconButton>
        )}
        {hasRemove && (
          <IconButton type="button" variant="ghost" size="icon-sm" label="Remove step" disabled={off} onClick={onRemoveItem}>
            <X className="size-3.5" aria-hidden />
          </IconButton>
        )}
      </div>
      <CollapsibleContent className="border-t border-border p-3">{children}</CollapsibleContent>
    </Collapsible>
  );
}

/** ObjectFieldTemplate for one step: orders the fields and shows only those the role and body type use. */
export function RestStep({ properties, formData, schema }: ObjectFieldTemplateProps) {
  const step = (formData ?? {}) as Step;
  const by = new Map(properties.filter((p) => !p.hidden).map((p) => [p.name, p.content]));
  const bodyType = step.bodyType ?? 'none';
  const partsTitle = typeof (schema.properties?.parts as { title?: string } | undefined)?.title === 'string' ? (schema.properties!.parts as { title: string }).title : 'Multipart parts';
  return (
    <div className="grid gap-4">
      {by.get('name')}
      <div className="flex flex-wrap items-start gap-4">
        {by.get('role')}
        {by.get('method')}
      </div>
      {by.get('path')}
      {by.get('query')}
      {by.get('headers')}
      {by.get('bodyType')}
      {(bodyType === 'json' || bodyType === 'raw') && by.get('body')}
      {bodyType === 'form' && by.get('form')}
      {bodyType === 'multipart' && (
        <div className="grid gap-1.5">
          <span className="text-sm font-medium">{partsTitle}</span>
          {by.get('parts')}
        </div>
      )}
      {by.get('expectedStatus')}
      {by.get('successPointer')}
      {by.get('extract')}
      {step.role === 'check' && by.get('certificatePointer')}
      {step.role === 'check' && by.get('fingerprintPointer')}
    </div>
  );
}
