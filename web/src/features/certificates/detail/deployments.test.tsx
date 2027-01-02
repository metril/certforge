import { http, HttpResponse } from 'msw';
import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import type { CertificateDeployment, Grant, ServerDeploymentStatus } from '@/api/types';
import { server } from '@/test/server';
import { authHandlers, makeCert, makeDeployment, makeGrant, makeSite, meWith, url } from '@/test/fixtures';
import { renderRoute } from '@/test/render';
import { certificateServerGrantsQuery } from '@/api/queries/grants';
import { POLL } from '@/lib/polling';
import { help } from '@/lib/help';

let rows: CertificateDeployment[];
let redeployed: string[];
let serverGrants: Grant[];
let grantQueries: string[];

function serverGrant(p: Partial<Grant> = {}, status: ServerDeploymentStatus = 'deployed', sd: Partial<NonNullable<Grant['serverDeployment']>> = {}): Grant {
  return makeGrant({
    id: 'g-s', clientId: null, clientName: null, runsOn: 'server', deployment: null, layoutId: null, layoutName: null,
    deployTargetId: 't-9', deployTargetName: 'firewall',
    serverDeployment: { status, versionId: 'v-1', lastError: null, deployedAt: null, updatedAt: '2026-01-01T00:00:00Z', ...sd },
    ...p,
  });
}

const clientRow = (list: HTMLElement, name: string) => within(list).getByRole('link', { name }).closest('li')!;
const serverRow = (list: HTMLElement, target: string) => within(list).getByRole('link', { name: target }).closest('li')!;

beforeEach(() => {
  redeployed = [];
  serverGrants = [];
  grantQueries = [];
  rows = [
    {
      grantId: 'g-1', clientId: 'cl-1', clientName: 'web-1', clientStatus: 'active', clientConnected: true, clientOnline: true, siteId: 's-1', delivery: 'push',
      layoutId: 'l-1', layoutName: 'nginx', deployTargetId: null, deployTargetName: null, deployment: makeDeployment(),
    },
    {
      grantId: 'g-2', clientId: 'cl-2', clientName: 'db-1', clientStatus: 'active', clientConnected: false, clientOnline: false, siteId: null, delivery: 'pull',
      layoutId: null, layoutName: null, deployTargetId: 't-1', deployTargetName: 'edge traefik',
      deployment: makeDeployment({ state: 'drift', installed: [{ path: '/etc/ssl/www.pem', sha256: 'bb'.repeat(32) }] }),
    },
  ];
  server.use(
    ...authHandlers({ authed: true }),
    http.get(url('/orgs/org-1/certificates/c-1'), () => HttpResponse.json(makeCert())),
    http.get(url('/orgs/org-1/certificates/c-1/deployments'), () => HttpResponse.json({ items: rows })),
    http.get(url('/orgs/org-1/grants'), ({ request }) => {
      grantQueries.push(new URL(request.url).search);
      return HttpResponse.json({ items: serverGrants });
    }),
    http.get(url('/orgs/org-1/sites'), () => HttpResponse.json({ items: [makeSite({ id: 's-1', name: 'Rack A' })] })),
    http.get(url('/orgs/org-1/acme-accounts'), () => HttpResponse.json([])),
    http.post(url('/orgs/org-1/grants/:id/redeploy'), ({ params }) => {
      redeployed.push(params.id as string);
      return HttpResponse.json({});
    }),
  );
});

it('lists every client holding the certificate with state and installed files', async () => {
  renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  const web = within(list).getByRole('link', { name: 'web-1' }).closest('li')!;
  for (const text of ['Online', 'Rack A', 'Push', 'Deployed', 'Up to date', '1/1 files match']) expect(within(web).getByText(text)).toBeInTheDocument();
  const db = within(list).getByRole('link', { name: 'db-1' });
  expect(db).toHaveAttribute('href', '/o/acme/clients/cl-2/certificates?open=g-2');
  for (const text of ['Offline', 'Pull', 'Drift', 'Files changed']) expect(within(db.closest('li')!).getByText(text)).toBeInTheDocument();
  expect(within(db.closest('li')!).getByText('0/1 files match')).toHaveClass('text-drift');
});

it('shows the layout and deploy target of each grant, linking to Delivery', async () => {
  renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  const web = within(list).getByRole('link', { name: 'web-1' }).closest('li')!;
  expect(within(web).getByRole('link', { name: 'nginx' })).toHaveAttribute('href', '/o/acme/delivery/layouts/l-1/edit');
  expect(within(web).queryByRole('link', { name: 'edge traefik' })).not.toBeInTheDocument();
  const db = within(list).getByRole('link', { name: 'db-1' }).closest('li')!;
  expect(within(db).getByRole('link', { name: 'edge traefik' })).toHaveAttribute('href', '/o/acme/delivery/targets/t-1/overview');
  expect(within(db).queryByRole('link', { name: 'nginx' })).not.toBeInTheDocument();
});

it('shows a pull client seen recently as Online', async () => {
  rows = [{ ...rows[1], clientOnline: true }];
  renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  expect(within(within(list).getByRole('link', { name: 'db-1' }).closest('li')!).getByText('Online')).toBeInTheDocument();
});

it('redeploys one row', async () => {
  const { user } = renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  await user.click(within(within(list).getByRole('link', { name: 'db-1' }).closest('li')!).getByRole('button', { name: 'Redeploy' }));
  await waitFor(() => expect(redeployed).toEqual(['g-2']));
});

it('points at Clients when nothing holds it', async () => {
  rows = [];
  renderRoute('/o/acme/certificates/c-1/deployments');
  expect(await screen.findByText('Not granted to any client or agentless target yet.')).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'Open clients' })).toHaveAttribute('href', '/o/acme/clients');
  expect(screen.getByRole('link', { name: 'Open deploy targets' })).toHaveAttribute('href', '/o/acme/delivery/targets');
});

it('disables Redeploy for a viewer', async () => {
  server.use(http.get(url('/auth/me'), () => HttpResponse.json(meWith([{ role: 'viewer', orgId: 'org-1' }]))));
  renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  for (const button of within(list).getAllByRole('button', { name: 'Redeploy' })) expect(button).toBeDisabled();
});

it('shows Out of date when the installed version is not the certificate\'s current one, and No version yet before a first issue', async () => {
  rows = [
    { ...rows[0], deployment: makeDeployment({ versionId: 'v-0' }) },
    { ...rows[1], deployment: makeDeployment({ state: 'pending', versionId: null, installed: [], reportedAt: null }) },
  ];
  renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  expect(within(within(list).getByRole('link', { name: 'web-1' }).closest('li')!).getByText(/^Out of date/)).toBeInTheDocument();
  expect(within(within(list).getByRole('link', { name: 'db-1' }).closest('li')!).getByText('No version yet')).toBeInTheDocument();
});

it('lists server grants after client rows, sorted by target, and skips agent grants from the grants list', async () => {
  serverGrants = [
    serverGrant({ id: 'g-z', deployTargetId: 't-z', deployTargetName: 'zeta' }, 'deployed', { versionId: 'v-0' }),
    serverGrant({ id: 'g-p', deployTargetId: 't-p', deployTargetName: 'alpha', layoutId: 'l-2', layoutName: 'pem only' }, 'pending', { versionId: null }),
    makeGrant({ id: 'g-1' }),
  ];
  renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  const items = within(list).getAllByRole('listitem');
  expect(items).toHaveLength(4);
  expect(items[2]).toHaveTextContent('alpha');
  expect(items[3]).toHaveTextContent('zeta');
  expect(grantQueries[0]).toBe('?certificateId=c-1');
  const alpha = serverRow(list, 'alpha');
  for (const text of ['Agentless', '–', 'Push', 'Pending', 'Not installed yet']) expect(within(alpha).getByText(text)).toBeInTheDocument();
  expect(within(alpha).getByRole('link', { name: 'pem only' })).toHaveAttribute('href', '/o/acme/delivery/layouts/l-2/edit');
  expect(within(alpha).getByRole('link', { name: 'alpha' })).toHaveAttribute('href', '/o/acme/delivery/targets/t-p/overview');
  expect(within(alpha).getAllByRole('link')).toHaveLength(2);
  expect(within(serverRow(list, 'zeta')).getByText('Out of date')).toBeInTheDocument();
  await waitFor(() => expect(alpha.childElementCount).toBe(items[0]!.childElementCount));
});

it('shows a certificate held only by a server target, with its error readable by click', async () => {
  rows = [];
  serverGrants = [serverGrant({}, 'failed', { lastError: 'ssh: handshake failed' })];
  const { user } = renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  const row = serverRow(list, 'firewall');
  expect(within(row).getByText('Failed')).toBeInTheDocument();
  expect(within(row).getByText('Not installed yet')).toBeInTheDocument();
  expect(within(row).queryByText('Up to date')).not.toBeInTheDocument();
  await user.click(within(row).getByRole('button', { name: 'Show error' }));
  expect(await screen.findByRole('dialog')).toHaveTextContent('ssh: handshake failed');
});

it('redeploys a server grant', async () => {
  serverGrants = [serverGrant()];
  const { user } = renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  await user.click(within(serverRow(list, 'firewall')).getByRole('button', { name: 'Redeploy' }));
  await waitFor(() => expect(redeployed).toEqual(['g-s']));
});

it('disables a server row Redeploy for a viewer', async () => {
  server.use(http.get(url('/auth/me'), () => HttpResponse.json(meWith([{ role: 'viewer', orgId: 'org-1' }]))));
  serverGrants = [serverGrant()];
  renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  expect(within(serverRow(list, 'firewall')).getByRole('button', { name: 'Redeploy' })).toBeDisabled();
});

it('shows the client rows and an error with retry when server grants fail to load', async () => {
  let fail = true;
  serverGrants = [serverGrant()];
  server.use(http.get(url('/orgs/org-1/grants'), () => (fail ? HttpResponse.json({ title: 'boom' }, { status: 500 }) : HttpResponse.json({ items: serverGrants }))));
  const { user } = renderRoute('/o/acme/certificates/c-1/deployments');
  expect(await screen.findByText(/Couldn't load agentless targets/, {}, { timeout: 5000 })).toBeInTheDocument();
  expect(screen.getByRole('link', { name: 'web-1' })).toBeInTheDocument();
  fail = false;
  await user.click(screen.getByRole('button', { name: 'Retry' }));
  expect(await screen.findByRole('link', { name: 'firewall' })).toBeInTheDocument();
});

it('never says "not granted" when one query failed and the other is empty', async () => {
  serverGrants = [];
  server.use(http.get(url('/orgs/org-1/certificates/c-1/deployments'), () => HttpResponse.json({ title: 'boom' }, { status: 500 })));
  renderRoute('/o/acme/certificates/c-1/deployments');
  expect(await screen.findByText(/Couldn't load client deployments/, {}, { timeout: 5000 })).toBeInTheDocument();
  expect(screen.queryByText(/Not granted/)).not.toBeInTheDocument();
});

it('polls server grants while one is pending and stops when settled', () => {
  const interval = certificateServerGrantsQuery('org-1', 'c-1').refetchInterval as (q: { state: { data?: Grant[] } }) => number;
  expect(interval({ state: { data: [serverGrant({}, 'pending')] } })).toBe(POLL.live);
  expect(interval({ state: { data: [serverGrant()] } })).toBe(POLL.list);
});

it('counts server grants in the header "Used by"', async () => {
  server.use(http.get(url('/orgs/org-1/certificates/c-1'), () => HttpResponse.json(makeCert({ grantCount: 2 }))));
  renderRoute('/o/acme/certificates/c-1/deployments');
  expect(await screen.findByRole('button', { name: '2 grants' })).toBeInTheDocument();
});

it('says when a not-deployed server grant was last deployed, and shows drift details by click', async () => {
  serverGrants = [serverGrant({}, 'drift', { lastError: 'served certificate differs', deployedAt: new Date(Date.now() - 3 * 86_400_000).toISOString() })];
  const { user } = renderRoute('/o/acme/certificates/c-1/deployments');
  const row = serverRow(await screen.findByRole('list', { name: 'Deployments' }), 'firewall');
  expect(within(row).getByText('Last deployed 3 d ago')).toBeInTheDocument();
  expect(within(row).queryByText('Up to date')).not.toBeInTheDocument();
  await user.click(within(row).getByRole('button', { name: 'Show details' }));
  expect(await screen.findByRole('dialog')).toHaveTextContent('served certificate differs');
});

it('shows the error, not "not granted", when a refetch of empty data fails', async () => {
  rows = [];
  const { queryClient } = renderRoute('/o/acme/certificates/c-1/deployments');
  await screen.findByText(/Not granted/);
  server.use(http.get(url('/orgs/org-1/grants'), () => HttpResponse.json({ title: 'boom' }, { status: 500 })));
  await queryClient.invalidateQueries({ queryKey: ['grants'] });
  expect(await screen.findByText(/Couldn't load agentless targets/, {}, { timeout: 5000 })).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
  expect(screen.queryByText(/Not granted/)).not.toBeInTheDocument();
});

it('gives the State column a fixed track in the header and both row kinds', async () => {
  serverGrants = [serverGrant()];
  renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  const grids = [list.previousElementSibling!, ...within(list).getAllByRole('listitem')];
  for (const el of grids) expect(el.className).toContain('_140px_');
});

const OLD = [{ path: '/etc/ssl/www.pem', sha256: 'bb'.repeat(32) }];

it.each([
  ['pending, old files', { state: 'pending', installed: OLD }, 'Update pending', '0/1 files match'],
  ['failed, old files', { state: 'failed', installed: OLD }, 'Update failed', '0/1 files match'],
  ['pending, not reported', { state: 'pending', installed: OLD, reportedAt: null }, 'Not installed yet', null],
  ['pending, reported with nothing installed', { state: 'pending', installed: [] }, 'Update pending', '0/1 files match'],
  ['failed, reported with nothing installed', { state: 'failed', installed: [] }, 'Update failed', '0/1 files match'],
  ['drift', { state: 'drift', installed: [] }, 'Files changed', '0/1 files match'],
  ['failed, never reported', { state: 'failed', installed: [], reportedAt: null }, 'Not installed yet', null],
  ['pending, all files match', { state: 'pending' }, 'Up to date', '1/1 files match'],
  ['failed, all files match an older version', { state: 'failed', versionId: 'v-0' }, 'Out of date', '1/1 files match'],
  ['pending, nothing expected', { state: 'pending', expected: [] }, 'Update pending', '0/0 files match'],
] as const)('names an agent row\'s version only once it is installed (%s)', async (_, p, note, files) => {
  rows = [{ ...rows[0]!, deployment: makeDeployment(p as unknown as Partial<CertificateDeployment['deployment']>) }];
  renderRoute('/o/acme/certificates/c-1/deployments');
  const row = clientRow(await screen.findByRole('list', { name: 'Deployments' }), 'web-1');
  expect(within(row).getByText(note)).toBeInTheDocument();
  if (note !== 'Up to date') expect(within(row).queryByText('Up to date')).not.toBeInTheDocument();
  if (files) expect(within(row).getByText(files)).toBeInTheDocument();
  else expect(within(row).queryByText(/files match/)).not.toBeInTheDocument();
});

it('explains the Agentless and Installed version labels', async () => {
  serverGrants = [serverGrant()];
  const { user } = renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  await user.click(within(serverRow(list, 'firewall')).getByRole('button', { name: 'Help: Agentless' }));
  expect(await screen.findByRole('dialog')).toHaveTextContent(help['deploy.agentless'].text);
  expect(screen.getByRole('button', { name: 'Help: Installed version' })).toBeInTheDocument();
});

it('shows cut-off client and target names in full, one tooltip at a time, with the connection never truncated away', async () => {
  vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(300);
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(100);
  // Hovering a link preloads its page.
  server.use(http.get(url('/orgs/org-1/clients/cl-1'), () => HttpResponse.json({}, { status: 404 })));
  const { user } = renderRoute('/o/acme/certificates/c-1/deployments');
  const list = await screen.findByRole('list', { name: 'Deployments' });
  await user.hover(within(list).getByRole('link', { name: 'edge traefik' }));
  expect(await screen.findByRole('tooltip')).toHaveTextContent('edge traefik');
  // jsdom has no rects, so Radix's hover grace area never clears by pointer.
  await user.keyboard('{Escape}');
  await user.hover(within(list).getByRole('link', { name: 'web-1' }));
  await waitFor(() => expect(screen.getByRole('tooltip')).toHaveTextContent('web-1'));
  expect(within(clientRow(list, 'web-1')).getByText('Online').parentElement).toHaveClass('shrink-0');
  vi.restoreAllMocks();
});
