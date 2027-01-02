import { Card } from '@/components/Card';
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { CircleAlert, RotateCw } from 'lucide-react';
import { errorMessage } from '@/api/errors';
import { certificateDeploymentsQuery, certificateServerGrantsQuery, useRedeployGrant } from '@/api/queries/grants';
import { sitesQuery } from '@/api/queries/sites';
import type { Certificate, CertificateDeployment, Grant } from '@/api/types';
import { ConnectionDot } from '@/components/ConnectionDot';
import { DeploymentChip } from '@/components/DeploymentChip';
import { EmptyState } from '@/components/EmptyState';
import { EntityLink } from '@/components/EntityLink';
import { ErrorState } from '@/components/ErrorState';
import { HelpTip } from '@/components/HelpTip';
import { IconButton } from '@/components/IconButton';
import { Truncate } from '@/components/Truncate';
import { ServerDeploymentChip } from '@/components/ServerDeploymentChip';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { DELIVERY_LABEL, fileRows, type Connection } from '@/lib/clientStatus';
import { useMe } from '@/lib/org';
import { can } from '@/lib/permissions';
import { RUNS_ON_META } from '@/lib/targets';
import { relTime } from '@/lib/time';
import { cn } from '@/lib/utils';
import { ClientWriteTip } from '@/features/clients/detail/ClientWriteTip';

const ROW = 'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1 border-b border-border py-2 text-sm last:border-0 lg:min-h-9 lg:py-1';
// Rows stack below lg. At lg the minimums (with Target, "Agentless" and "Installed version") fit the card.
// State is fixed: its widest content ("Deployed" chip with help, plus the error button) is 140px.
const COLS = 'lg:grid-cols-[minmax(106px,1fr)_minmax(0,112px)_56px_minmax(0,120px)_minmax(96px,120px)_140px_minmax(114px,160px)_112px]';

const versionNote = (versionId: string | null | undefined, cert: Certificate) =>
  !versionId ? 'No version yet' : versionId === cert.currentVersion?.id ? 'Up to date' : 'Out of date';

// An agent row's versionId is set as soon as a deploy is queued, so it names the
// installed version only once the state or the reported files prove it.
function installedNote(d: CertificateDeployment, cert: Certificate): { version: string; files?: string; mismatch?: boolean } {
  const dep = d.deployment;
  if (!dep.versionId) return { version: versionNote(dep.versionId, cert) };
  const ok = fileRows(dep).filter((r) => r.match === 'ok').length;
  const total = dep.expected.length;
  // An empty installed list proves nothing: agents send one when a fetch or pre-deploy step fails.
  const version =
    dep.state === 'ok' || (!!dep.reportedAt && total > 0 && ok === total)
      ? versionNote(dep.versionId, cert)
      : dep.state === 'drift'
        ? 'Files changed'
        : !dep.reportedAt
          ? 'Not installed yet'
          : dep.state === 'failed'
            ? 'Update failed'
            : 'Update pending';
  if (!dep.reportedAt) return { version };
  return { version, files: `${ok}/${total} files match`, mismatch: ok < total };
}

// CertificateDeployment carries no lastSeen, so `connection()` can't tell
// "offline" from "never connected" here — state the reading directly
// instead (revoked wins, then the server's own online/offline verdict),
// matching what the list/detail/Overview show for the same client.
const connectionKind = (d: CertificateDeployment): Connection => (d.clientStatus === 'revoked' ? 'revoked' : d.clientOnline ? 'online' : 'offline');

// A server grant's versionId is what is deployed or being deployed, so it names
// the installed version only once the status is deployed.
function serverInstalled(sd: Grant['serverDeployment'], cert: Certificate): string {
  if (sd?.status === 'deployed') return versionNote(sd.versionId, cert);
  return sd?.deployedAt ? `Last deployed ${relTime(sd.deployedAt)}` : 'Not installed yet';
}

function InstalledNote({ note }: { note: ReturnType<typeof installedNote> }) {
  return (
    <span className="grid min-w-0 text-xs leading-tight text-ink-muted">
      <span>{note.version}</span>
      {note.files && <span className={cn(note.mismatch && 'text-drift')}>{note.files}</span>}
    </span>
  );
}

/** The last deploy error or drift details in full, by click or keyboard (the chip's tooltip is hover-only). */
function LastError({ error, drift }: { error: string; drift: boolean }) {
  return (
    <Popover>
      <PopoverTrigger asChild>
        <IconButton type="button" variant="ghost" size="icon-sm" className="size-6 shrink-0" label={drift ? 'Show details' : 'Show error'}>
          <CircleAlert className={cn('size-3.5', drift ? 'text-drift' : 'text-failed')} aria-hidden />
        </IconButton>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 max-w-[calc(100vw-2rem)] p-2">
        <p className="max-h-60 overflow-y-auto break-words text-xs">{error}</p>
      </PopoverContent>
    </Popover>
  );
}

/** A layout or target name linking to its Delivery sheet; "–" when the grant has none. */
function DeliveryRef({ orgSlug, kind, id, name }: { orgSlug: string; kind: 'layouts' | 'targets'; id: string | null; name: string | null }) {
  if (!id) return <span className="text-ink-muted">–</span>;
  const cls = 'block truncate hover:underline';
  return (
    <Truncate>
      {kind === 'targets' ? (
        <Link to="/o/$org/delivery/targets/$id/$tab" params={{ org: orgSlug, id, tab: 'overview' }} className={cls}>{name ?? id}</Link>
      ) : (
        <Link to="/o/$org/delivery/layouts/$id/edit" params={{ org: orgSlug, id }} className={cls}>{name ?? id}</Link>
      )}
    </Truncate>
  );
}

export function DeploymentsTab({ cert, orgId, orgSlug }: { cert: Certificate; orgId: string; orgSlug: string }) {
  const me = useMe();
  const allowed = can(me, 'clients:read', orgId);
  const canWrite = can(me, 'clients:write', orgId);
  const q = useQuery({ ...certificateDeploymentsQuery(orgId, cert.id), enabled: allowed });
  const s = useQuery({ ...certificateServerGrantsQuery(orgId, cert.id), enabled: allowed });
  const { data: sites = [] } = useQuery({ ...sitesQuery(orgId), enabled: allowed });
  const redeploy = useRedeployGrant(orgId);
  if (!allowed) return <EmptyState message="Needs the clients:read permission." />;
  // errorUpdateCount keeps a failed side's error up while its retry is in flight, instead of falling back to Loading.
  const failed = (x: typeof q | typeof s) => x.data === undefined && x.errorUpdateCount > 0;
  if ((q.isPending && !failed(q)) || (s.isPending && !failed(s))) return <p className="text-ink-muted">Loading…</p>;
  if (failed(q) && failed(s)) {
    return (
      <ErrorState
        message={`Couldn't load deployments. ${errorMessage(q.error ?? s.error)}`}
        onRetry={() => {
          void q.refetch();
          void s.refetch();
        }}
      />
    );
  }
  const clientRows = q.data ?? [];
  const serverRows = [...(s.data ?? [])].sort((a: Grant, b: Grant) => (a.deployTargetName ?? '').localeCompare(b.deployTargetName ?? ''));
  const partial = failed(q) ? { what: 'client deployments', x: q } : failed(s) ? { what: 'agentless targets', x: s } : null;
  const partialError = partial && (
    <ErrorState message={`Couldn't load ${partial.what}. ${partial.x.error ? errorMessage(partial.x.error) : ''}`} onRetry={() => void partial.x.refetch()} />
  );
  if (clientRows.length === 0 && serverRows.length === 0) {
    // A failed refetch keeps its cached empty data: still not proof that nothing holds the certificate.
    const errored = [
      { what: 'client deployments', x: q },
      { what: 'agentless targets', x: s },
    ].filter(({ x }) => x.isError || failed(x));
    if (errored.length > 0) {
      return (
        <ErrorState
          message={`Couldn't load ${errored.map((e) => e.what).join(' and ')}. ${errored[0]!.x.error ? errorMessage(errored[0]!.x.error) : ''}`}
          onRetry={() => errored.forEach((e) => void e.x.refetch())}
        />
      );
    }
    return (
      <EmptyState message="Not granted to any client or agentless target yet.">
        <div className="flex flex-wrap gap-2">
          <Button asChild variant="outline">
            <Link to="/o/$org/clients" params={{ org: orgSlug }}>
              Open clients
            </Link>
          </Button>
          <Button asChild variant="outline">
            <Link to="/o/$org/delivery/targets" params={{ org: orgSlug }}>
              Open deploy targets
            </Link>
          </Button>
        </div>
      </EmptyState>
    );
  }
  const siteName = (id: string | null) => (id ? (sites.find((x) => x.id === id)?.name ?? '–') : '–');
  const redeploying = (id: string) => redeploy.isPending && redeploy.variables === id;
  const ServerIcon = RUNS_ON_META.server.icon;
  return (
    <Card className="grid gap-2 p-4">
      <div className={cn('hidden gap-3 border-b border-border pb-1 text-xs text-ink-muted lg:grid', COLS)}>
        <span className="inline-flex items-center gap-1">
          Client <HelpTip id="cert.deployments" />
        </span>
        <span className="truncate">Site</span>
        <span>Delivery</span>
        <span className="inline-flex min-w-0 items-center gap-1">
          <span className="truncate">Layout</span> <HelpTip id="grant.layout" />
        </span>
        <span className="inline-flex min-w-0 items-center gap-1">
          <span className="truncate">Target</span> <HelpTip id="grant.target" />
        </span>
        <span>State</span>
        <span className="inline-flex items-center gap-1 whitespace-nowrap">
          Installed version <HelpTip id="deploy.installed" label="Installed version" />
        </span>
        <span />
      </div>
      <ul aria-label="Deployments" className="grid">
        {clientRows.map((d) => (
          <li key={d.grantId} className={cn(ROW, COLS)}>
            {/* The first track can be too narrow for name and status side by side, so the grid stacks them. */}
            <span className="flex min-w-0 items-center gap-2 lg:flex-col lg:items-start lg:gap-0">
              <Truncate className="lg:w-full">
                <Link
                  to="/o/$org/clients/$id/$tab"
                  params={{ org: orgSlug, id: d.clientId, tab: 'certificates' }}
                  search={{ open: d.grantId }}
                  className="block truncate font-semibold hover:underline"
                >
                  {d.clientName}
                </Link>
              </Truncate>
              <ConnectionDot client={{ status: d.clientStatus, online: d.clientOnline, lastSeen: null }} kind={connectionKind(d)} className="shrink-0 lg:text-xs" />
            </span>
            <Truncate>
              <EntityLink kind="site" id={d.siteId} orgId={orgId} className="block truncate">
                {siteName(d.siteId)}
              </EntityLink>
            </Truncate>
            <span>{DELIVERY_LABEL[d.delivery]}</span>
            <DeliveryRef orgSlug={orgSlug} kind="layouts" id={d.layoutId} name={d.layoutName} />
            <DeliveryRef orgSlug={orgSlug} kind="targets" id={d.deployTargetId} name={d.deployTargetName} />
            <DeploymentChip state={d.deployment.state} withHelp />
            <InstalledNote note={installedNote(d, cert)} />
            <ClientWriteTip canWrite={canWrite} revoked={d.clientStatus === 'revoked'} side="left">
              <Button
                size="sm"
                variant="outline"
                disabled={!canWrite || d.clientStatus === 'revoked' || redeploying(d.grantId)}
                onClick={() => redeploy.mutate(d.grantId)}
              >
                <RotateCw className="size-3.5" aria-hidden />
                Redeploy
              </Button>
            </ClientWriteTip>
          </li>
        ))}
        {serverRows.map((g) => {
          const sd = g.serverDeployment;
          return (
            <li key={g.id} className={cn(ROW, COLS)}>
              <span className="flex min-w-0 items-center gap-1.5 text-ink-muted">
                <ServerIcon className="size-3.5 shrink-0" aria-hidden />
                <span className="whitespace-nowrap">Agentless</span>
                <HelpTip id="deploy.agentless" label="Agentless" />
              </span>
              <span className="text-ink-muted">–</span>
              <span>{DELIVERY_LABEL[g.delivery]}</span>
              <DeliveryRef orgSlug={orgSlug} kind="layouts" id={g.layoutId} name={g.layoutName ?? null} />
              <DeliveryRef orgSlug={orgSlug} kind="targets" id={g.deployTargetId} name={g.deployTargetName ?? null} />
              <span className="flex items-center gap-1">
                {sd ? <ServerDeploymentChip status={sd.status} lastError={sd.lastError} withHelp /> : <span className="text-ink-muted">–</span>}
                {sd?.lastError && <LastError error={sd.lastError} drift={sd.status === 'drift'} />}
              </span>
              <InstalledNote note={{ version: serverInstalled(sd, cert) }} />
              <ClientWriteTip canWrite={canWrite} revoked={false} side="left">
                <Button size="sm" variant="outline" disabled={!canWrite || redeploying(g.id)} onClick={() => redeploy.mutate(g.id)}>
                  <RotateCw className="size-3.5" aria-hidden />
                  Redeploy
                </Button>
              </ClientWriteTip>
            </li>
          );
        })}
      </ul>
      {partialError}
    </Card>
  );
}
