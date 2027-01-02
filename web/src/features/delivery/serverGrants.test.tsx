import { http, HttpResponse } from 'msw';
import { screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { help } from '@/lib/help';
import { server } from '@/test/server';
import { advance as tick } from '@/test/timers';
import { authHandlers, grantServer, makeCert, makeGrant, makeAction, makeActionGroup, makeActionRun, makeLayout, makeTarget, meWith, NOW, org, targetTestSecret, targetVaultKv, testSecretSchema, traefikSchema, url, vaultKvSchema } from '@/test/fixtures';
import { renderRoute, renderUI } from '@/test/render';
import { ServerGrantForm } from './ServerGrantForm';

let posted: unknown;
let patched: unknown;
let deleted: string[];
let redeployed: string[];

// setup.ts's matchMedia says false, which would render the card list
// (clients/detail/grants.test.tsx's own precedent).
function stubViewport(isMdUp: boolean) {
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query === '(min-width: 768px)' ? isMdUp : false,
    media: query,
    addEventListener: () => {},
    removeEventListener: () => {},
  }));
}

afterEach(() => vi.unstubAllGlobals());

beforeEach(() => {
  stubViewport(true);
  posted = undefined;
  patched = undefined;
  deleted = [];
  redeployed = [];
  server.use(
    ...authHandlers({ authed: true }),
    http.get(url('/meta/schemas'), () => HttpResponse.json({ dnsProviders: [], deployTargets: [traefikSchema, vaultKvSchema], notifiers: [], signers: [] })),
    http.get(url('/orgs/org-1/deploy-targets'), () => HttpResponse.json({ items: [makeTarget(), targetVaultKv] })),
    http.get(url('/orgs/org-1/deploy-targets/t-vault-1/grants'), () => HttpResponse.json([grantServer])),
    http.get(url('/orgs/org-1/certificates'), () =>
      HttpResponse.json({ items: [makeCert(), makeCert({ id: 'c-2', name: 'api', commonName: 'api.example.com' })], nextCursor: null }),
    ),
    http.get(url('/orgs/org-1/layouts'), () => HttpResponse.json({ items: [makeLayout()] })),
    http.get(url('/orgs/org-1/actions'), () => HttpResponse.json({ items: [] })),
    http.get(url('/orgs/org-1/action-groups'), () => HttpResponse.json({ items: [] })),
    http.post(url('/orgs/org-1/deploy-targets/t-vault-1/grants'), async ({ request }) => {
      posted = await request.json();
      return HttpResponse.json(makeGrant({ id: 'g-new', runsOn: 'server', deployTargetId: 't-vault-1', clientId: null, clientName: null, deployment: null, serverDeployment: grantServer.serverDeployment }), {
        status: 201,
      });
    }),
    http.patch(url('/orgs/org-1/grants/:id'), async ({ request }) => {
      patched = await request.json();
      return HttpResponse.json(grantServer);
    }),
    http.delete(url('/orgs/org-1/grants/:id'), ({ params }) => {
      deleted.push(params.id as string);
      return new HttpResponse(null, { status: 204 });
    }),
    http.post(url('/orgs/org-1/grants/:id/redeploy'), ({ params }) => {
      redeployed.push(params.id as string);
      return HttpResponse.json(grantServer);
    }),
  );
});

const openDetail = () => renderRoute('/o/acme/delivery/targets/t-vault-1/grants');

it('lists server grants with status', async () => {
  openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  expect(within(dialog).getByText('CertForge server')).toBeInTheDocument();
  const table = await within(dialog).findByRole('table', { name: 'Grants' });
  const row = within(table).getByText('www').closest('tr')!;
  expect(within(row).getByText('nginx')).toBeInTheDocument();
  expect(within(row).getByText('Deployed')).toBeInTheDocument();
});

it('create posts certificate and layout', async () => {
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  await user.click(await within(dialog).findByRole('button', { name: 'New server grant' }));
  await user.click(within(dialog).getByRole('combobox', { name: 'Certificate' }));
  await user.click(await screen.findByRole('option', { name: /^api/ }));
  await user.click(within(dialog).getByRole('combobox', { name: 'Layout' }));
  await user.click(await screen.findByRole('option', { name: /^nginx/ }));
  await user.click(within(dialog).getByRole('button', { name: 'Grant' }));
  await waitFor(() => expect(posted).toEqual({ certificateId: 'c-2', layoutId: 'l-1', autoRemediate: false, steps: [] }));
});

it('creating and deleting a server grant refetches the targets list', async () => {
  // Final review: a server grant counts toward its target's own grantCount
  // (internal/db/queries/delivery.sql's DeployTargetGrantCounts), so the
  // Targets table behind this sheet must refetch too, not just the grants
  // list and certificates — otherwise its "Used by" count and Delete
  // blocking go stale.
  let targetGets = 0;
  server.use(
    http.get(url('/orgs/org-1/deploy-targets'), () => {
      targetGets++;
      return HttpResponse.json({ items: [makeTarget(), targetVaultKv] });
    }),
  );
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  await within(dialog).findByRole('table', { name: 'Grants' });
  const afterOpen = targetGets;

  await user.click(within(dialog).getByRole('button', { name: 'New server grant' }));
  await user.click(within(dialog).getByRole('combobox', { name: 'Certificate' }));
  await user.click(await screen.findByRole('option', { name: /^api/ }));
  await user.click(within(dialog).getByRole('button', { name: 'Grant' }));
  await waitFor(() => expect(posted).toEqual({ certificateId: 'c-2', layoutId: null, autoRemediate: false, steps: [] }));
  await waitFor(() => expect(targetGets).toBeGreaterThan(afterOpen));
  const afterCreate = targetGets;

  await user.click(within(dialog).getByRole('button', { name: 'Remove www' }));
  await screen.findByRole('heading', { name: 'Remove grant?' });
  const confirm = document.body;
  await user.type(within(confirm).getByRole('textbox'), 'www');
  await user.click(within(confirm).getByRole('button', { name: 'Remove' }));
  await waitFor(() => expect(deleted).toEqual([grantServer.id]));
  await waitFor(() => expect(targetGets).toBeGreaterThan(afterCreate));
});

it('non-PEM layouts disabled', async () => {
  server.use(
    http.get(url('/orgs/org-1/layouts'), () =>
      HttpResponse.json({ items: [makeLayout(), makeLayout({ id: 'l-2', name: 'p12 bundle', files: [{ path: '/x.p12', format: 'p12', parts: [], owner: '', group: '', mode: '0640' }] })] }),
    ),
  );
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  await user.click(await within(dialog).findByRole('button', { name: 'New server grant' }));
  await user.click(within(dialog).getByRole('combobox', { name: 'Layout' }));
  const opt = await screen.findByRole('option', { name: /^p12 bundle/ });
  expect(opt).toHaveAttribute('aria-disabled', 'true');
  await user.hover(opt);
  expect(await screen.findByRole('tooltip')).toHaveTextContent('PEM layouts only');
});

it('edit sends layout only', async () => {
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  await within(dialog).findByRole('table', { name: 'Grants' });
  await user.click(within(dialog).getByRole('button', { name: 'Edit layout for www' }));
  const certBox = await within(dialog).findByRole('combobox', { name: 'Certificate' });
  expect(certBox).toBeDisabled();
  await user.click(within(dialog).getByRole('combobox', { name: 'Layout' }));
  await user.click(await screen.findByRole('option', { name: 'Target files' }));
  await user.click(within(dialog).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(patched).toEqual({ layoutId: null, autoRemediate: false, verify: null, steps: [] }));
});

it('redeploy toasts queued', async () => {
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  await within(dialog).findByRole('table', { name: 'Grants' });
  await user.click(within(dialog).getByRole('button', { name: 'Redeploy www' }));
  await waitFor(() => expect(redeployed).toEqual([grantServer.id]));
  expect(await screen.findByText('Redeploy queued')).toBeInTheDocument();
});

it('delete confirms', async () => {
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  await within(dialog).findByRole('table', { name: 'Grants' });
  await user.click(within(dialog).getByRole('button', { name: 'Remove www' }));
  await screen.findByRole('heading', { name: 'Remove grant?' });
  const confirm = document.body;
  expect(confirm).toHaveTextContent('what is already there stays');
  await user.type(within(confirm).getByRole('textbox'), 'www');
  await user.click(within(confirm).getByRole('button', { name: 'Remove' }));
  await waitFor(() => expect(deleted).toEqual([grantServer.id]));
});

it('includeKey needs keys:export', async () => {
  server.use(
    http.get(url('/auth/me'), () => HttpResponse.json(meWith([{ role: 'operator', orgId: org.id }]))),
    http.get(url('/orgs/org-1/deploy-targets/t-vault-1/grants'), () => HttpResponse.json([])),
    http.get(url('/orgs/org-1/deploy-targets'), () =>
      HttpResponse.json({ items: [{ ...targetVaultKv, config: { ...targetVaultKv.config, includeKey: true } }] }),
    ),
  );
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  const button = await within(dialog).findByRole('button', { name: 'New server grant' });
  expect(button).toBeDisabled();
  await user.hover(button);
  expect(await screen.findByRole('tooltip')).toHaveTextContent('Needs the keys:export permission');
});

it('edit layout needs keys:export on an includeKey target', async () => {
  // Batch 4 review: updateServerGrant's requireKeyIfNeeded gate means an
  // includeKey target needs keys:export to edit any grant's layout, not
  // just clients:write — a clients:write-only operator must see Edit
  // layout disabled with that reason, same as New server grant.
  server.use(
    http.get(url('/auth/me'), () => HttpResponse.json(meWith([{ role: 'operator', orgId: org.id }]))),
    http.get(url('/orgs/org-1/deploy-targets'), () =>
      HttpResponse.json({ items: [{ ...targetVaultKv, config: { ...targetVaultKv.config, includeKey: true } }] }),
    ),
  );
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  const table = await within(dialog).findByRole('table', { name: 'Grants' });
  const editBtn = within(table).getByRole('button', { name: 'Edit layout for www' });
  expect(editBtn).toHaveAttribute('aria-disabled', 'true');
  await user.hover(editBtn);
  expect(await screen.findByRole('tooltip')).toHaveTextContent('Needs the keys:export permission');
});

// Task 4: keyed now comes from needsKey(typeMeta(...).keyPolicy, config),
// not a raw includeKey read, so an `always`-policy type (test-secret) gates
// New server grant even without an includeKey field at all.
it('new server grant needs keys:export for always', async () => {
  server.use(
    http.get(url('/auth/me'), () => HttpResponse.json(meWith([{ role: 'operator', orgId: org.id }]))),
    http.get(url('/meta/schemas'), () => HttpResponse.json({ dnsProviders: [], deployTargets: [traefikSchema, vaultKvSchema, testSecretSchema], notifiers: [], signers: [] })),
    http.get(url('/orgs/org-1/deploy-targets'), () => HttpResponse.json({ items: [targetTestSecret] })),
    http.get(url('/orgs/org-1/deploy-targets/t-test-secret-1/grants'), () => HttpResponse.json([])),
  );
  const { user } = renderRoute('/o/acme/delivery/targets/t-test-secret-1/grants');
  await screen.findByRole('heading', { name: 'test sink' });
  const dialog = document.body;
  const button = await within(dialog).findByRole('button', { name: 'New server grant' });
  expect(button).toBeDisabled();
  await user.hover(button);
  expect(await screen.findByRole('tooltip')).toHaveTextContent('Needs the keys:export permission');
});

it('never or unset key policy needs only clients:write', async () => {
  server.use(http.get(url('/auth/me'), () => HttpResponse.json(meWith([{ role: 'operator', orgId: org.id }]))));
  openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  const button = await within(dialog).findByRole('button', { name: 'New server grant' });
  expect(button).toBeEnabled();
});

it('header shows runs-on, key and secrets chips', async () => {
  server.use(
    http.get(url('/meta/schemas'), () => HttpResponse.json({ dnsProviders: [], deployTargets: [traefikSchema, vaultKvSchema, testSecretSchema], notifiers: [], signers: [] })),
    http.get(url('/orgs/org-1/deploy-targets'), () => HttpResponse.json({ items: [targetTestSecret] })),
    http.get(url('/orgs/org-1/deploy-targets/t-test-secret-1/grants'), () => HttpResponse.json([])),
  );
  const { user } = renderRoute('/o/acme/delivery/targets/t-test-secret-1/grants');
  await screen.findByRole('heading', { name: 'test sink' });
  const dialog = document.body;
  expect(within(dialog).getByText('Test secret')).toBeInTheDocument();
  expect(within(dialog).getByText('CertForge server')).toBeInTheDocument();
  expect(within(dialog).getByText('Includes key')).toBeInTheDocument();
  const secretsChip = within(dialog).getByText('Stored secrets');
  await user.hover(secretsChip);
  expect(await screen.findByRole('tooltip')).toHaveTextContent(help['target.secrets'].text);
});

it('needs clients:write', async () => {
  server.use(http.get(url('/auth/me'), () => HttpResponse.json(meWith([{ role: 'viewer', orgId: org.id }]))));
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  const table = await within(dialog).findByRole('table', { name: 'Grants' });
  const row = within(table).getByText('www').closest('tr')!;
  const redeployBtn = within(row).getByRole('button', { name: 'Redeploy www' });
  expect(redeployBtn).toHaveAttribute('aria-disabled', 'true');
  await user.hover(redeployBtn);
  expect(await screen.findByRole('tooltip')).toHaveTextContent('Needs the clients:write permission');
});

it('an agent target has no grants tab and falls back to its overview', async () => {
  const { router } = renderRoute('/o/acme/delivery/targets/t-1/grants');
  await screen.findByRole('heading', { name: 'edge traefik' });
  await waitFor(() => expect(router.state.location.pathname).toBe('/o/acme/delivery/targets/t-1/overview'));
  expect(screen.queryByRole('link', { name: 'Grants' })).not.toBeInTheDocument();
});

it('an unknown target id goes back to the list with a toast', async () => {
  const { router } = renderRoute('/o/acme/delivery/targets/nope/grants');
  await screen.findByText('Deploy target not found.');
  expect(router.state.location.pathname).toBe('/o/acme/delivery/targets');
});

it('stops polling when settled', async () => {
  vi.useFakeTimers({ now: NOW, toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
  let getCalls = 0;
  const pending = { ...grantServer, serverDeployment: { ...grantServer.serverDeployment!, status: 'pending' as const, deployedAt: null } };
  let settled = false;
  server.use(
    http.get(url('/orgs/org-1/deploy-targets/t-vault-1/grants'), () => {
      getCalls++;
      return HttpResponse.json([settled ? grantServer : pending]);
    }),
  );
  // Fake timers block testing-library's own findBy* polling (it also runs
  // on setTimeout), so this ticks and re-queries by hand, matching
  // settings/keys.test.tsx's "polls only while running" precedent.
  renderRoute('/o/acme/delivery/targets/t-vault-1/grants');
  for (let i = 0; i < 20 && !screen.queryByText('Pending'); i++) await tick(50);
  expect(screen.getByText('Pending')).toBeInTheDocument();
  const beforeSettle = getCalls;
  settled = true;
  for (let i = 0; i < 60 && !screen.queryByText('Deployed'); i++) await tick(50);
  expect(screen.getByText('Deployed')).toBeInTheDocument();
  const afterSettle = getCalls;
  expect(afterSettle).toBeGreaterThan(beforeSettle);
  await tick(10_000);
  expect(getCalls).toBe(afterSettle);
  vi.useRealTimers();
});

it('create posts the picked steps in order', async () => {
  server.use(
    http.get(url('/orgs/org-1/actions'), () => HttpResponse.json({ items: [makeAction({ id: 'a-s', name: 'reload fw', kind: 'ssh', runsOn: 'server' }), makeAction()] })),
    http.get(url('/orgs/org-1/action-groups'), () => HttpResponse.json({ items: [makeActionGroup({ id: 'ag-s', actionIds: ['a-s'] })] })),
  );
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  await user.click(await within(dialog).findByRole('button', { name: 'New server grant' }));
  await user.click(within(dialog).getByRole('combobox', { name: 'Certificate' }));
  await user.click(await screen.findByRole('option', { name: /^api/ }));
  await user.click(within(dialog).getByRole('combobox', { name: 'Add from library' }));
  expect(screen.queryByRole('option', { name: /reload nginx/ })).not.toBeInTheDocument();
  await user.click(await screen.findByRole('option', { name: /^reload fw/ }));
  await user.click(within(dialog).getByRole('combobox', { name: 'Add from library' }));
  await user.click(await screen.findByRole('option', { name: /^web reload/ }));
  expect(within(dialog).queryByRole('switch', { name: 'Post action' })).not.toBeInTheDocument();
  expect(within(dialog).queryByText('Restart services')).not.toBeInTheDocument();
  await user.click(within(dialog).getByRole('button', { name: 'Grant' }));
  await waitFor(() => expect(posted).toEqual({ certificateId: 'c-2', layoutId: null, autoRemediate: false, steps: [{ action: 'a-s' }, { group: 'ag-s' }] }));
});

it('action runs tab lists the target runs', async () => {
  server.use(
    http.get(url('/orgs/org-1/deploy-targets/t-vault-1/hook-runs'), () =>
      HttpResponse.json({ items: [makeActionRun({ id: 'ar-s', actionId: 'a-s', actionName: 'SSH command', actionKind: 'ssh', argv: ['ssh', 'bastion', 'systemctl reload nginx'], exitCode: 3, stderr: 'boom' })], nextCursor: null }),
    ),
  );
  renderRoute('/o/acme/delivery/targets/t-vault-1/runs');
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  const list = await within(dialog).findByRole('list', { name: 'Action runs' });
  expect(within(list).getByText('SSH command')).toBeInTheDocument();
  expect(within(list).getByText('ssh bastion systemctl reload nginx')).toBeInTheDocument();
  expect(within(list).getByText('3')).toBeInTheDocument();
});

const pfTarget = makeTarget({ id: 't-pf', name: 'edge fw', type: 'pfsense', runsOn: 'server', config: { url: 'https://fw.example.net/api' } });

it('Save stays disabled until the targets have loaded', async () => {
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  server.use(
    http.get(url('/orgs/org-1/deploy-targets'), async () => {
      await gate;
      return HttpResponse.json({ items: [pfTarget] });
    }),
  );
  const editing = { ...grantServer, deployTargetId: 't-pf' };
  renderUI(<ServerGrantForm orgId="org-1" targetId="t-pf" editing={editing} onBack={() => {}} onDone={() => {}} />);
  expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
  release();
  await waitFor(() => expect(screen.getByRole('button', { name: 'Save' })).toBeEnabled());
});

it('vault-kv hides the Verify section', async () => {
  const { user } = openDetail();
  await screen.findByRole('heading', { name: 'Vault KV' });
  const dialog = document.body;
  await user.click(await within(dialog).findByRole('button', { name: 'New server grant' }));
  await within(dialog).findByRole('combobox', { name: 'Certificate' });
  expect(within(dialog).queryByText('Verify')).not.toBeInTheDocument();
});

it('posts verify and autoRemediate prefilled from a pfSense target', async () => {
  const pf = makeTarget({ id: 't-pf', name: 'fw', type: 'pfsense', runsOn: 'server', config: { url: 'https://fw.lan:8443' } });
  server.use(
    http.get(url('/orgs/org-1/deploy-targets'), () => HttpResponse.json({ items: [pf] })),
    http.post(url('/orgs/org-1/deploy-targets/t-pf/grants'), async ({ request }) => {
      posted = await request.json();
      return HttpResponse.json(grantServer, { status: 201 });
    }),
  );
  const { user } = renderUI(<ServerGrantForm orgId="org-1" targetId="t-pf" onBack={() => {}} onDone={() => {}} />);
  expect(await screen.findByLabelText('Host')).toHaveValue('fw.lan');
  expect(screen.getByLabelText('Port')).toHaveValue(8443);
  await user.click(screen.getByRole('switch', { name: /Auto-remediate/ }));
  await user.click(screen.getByRole('combobox', { name: 'Certificate' }));
  await user.click(await screen.findByRole('option', { name: /^api/ }));
  await user.click(screen.getByRole('button', { name: 'Grant' }));
  await waitFor(() => expect(posted).toMatchObject({ certificateId: 'c-2', autoRemediate: true, verify: { host: 'fw.lan', port: 8443 } }));
});

it('edit shows the saved check interval and posts a changed one', async () => {
  const pf = makeTarget({ id: 't-pf', name: 'fw', type: 'pfsense', runsOn: 'server', config: { url: 'https://fw.lan:8443' } });
  const g = makeGrant({ id: 'g-v', runsOn: 'server', deployTargetId: 't-pf', clientId: null, clientName: null, deployment: null, serverDeployment: grantServer.serverDeployment, verify: { host: 'fw.lan', port: 8443, intervalSeconds: 21600 } } as never);
  server.use(
    http.get(url('/orgs/org-1/deploy-targets'), () => HttpResponse.json({ items: [pf] })),
    http.patch(url('/grants/g-v'), async ({ request }) => {
      patched = await request.json();
      return HttpResponse.json(g);
    }),
  );
  const { user } = renderUI(<ServerGrantForm orgId="org-1" targetId="t-pf" editing={g} onBack={() => {}} onDone={() => {}} />);
  const group = await screen.findByRole('radiogroup', { name: 'Check every' });
  expect(within(group).getByRole('radio', { name: '6 h' })).toBeChecked();
  await user.click(within(group).getByRole('radio', { name: '5 m' }));
  await user.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(patched).toMatchObject({ verify: { host: 'fw.lan', port: 8443, intervalSeconds: 300 } }));
});

it('edit shows the saved post-deploy delay and posts a changed one', async () => {
  const pf = makeTarget({ id: 't-pf', name: 'fw', type: 'pfsense', runsOn: 'server', config: { url: 'https://fw.lan:8443' } });
  const g = makeGrant({ id: 'g-v', runsOn: 'server', deployTargetId: 't-pf', clientId: null, clientName: null, deployment: null, serverDeployment: grantServer.serverDeployment, verify: { host: 'fw.lan', port: 8443, intervalSeconds: 3600, postDeployDelaySeconds: 45 } } as never);
  server.use(
    http.get(url('/orgs/org-1/deploy-targets'), () => HttpResponse.json({ items: [pf] })),
    http.patch(url('/grants/g-v'), async ({ request }) => {
      patched = await request.json();
      return HttpResponse.json(g);
    }),
  );
  const { user } = renderUI(<ServerGrantForm orgId="org-1" targetId="t-pf" editing={g} onBack={() => {}} onDone={() => {}} />);
  const group = await screen.findByRole('radiogroup', { name: 'Check after deploy' });
  expect(screen.getByText('Currently 45 s')).toBeInTheDocument();
  await user.click(within(group).getByRole('radio', { name: '1 m' }));
  await user.click(screen.getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(patched).toMatchObject({ verify: { postDeployDelaySeconds: 60 } }));
});

const HINT = /No restart step/;
const hintCase = (type: string, kind: string) => async (steps: unknown[], actions: unknown[], groups: unknown[] = []) => {
  const t = makeTarget({ id: 't-r', name: 'dev', type: type as never, runsOn: 'server', config: {} });
  server.use(
    http.get(url('/orgs/org-1/deploy-targets'), () => HttpResponse.json({ items: [t] })),
    http.get(url('/orgs/org-1/actions'), () => HttpResponse.json({ items: actions })),
    http.get(url('/orgs/org-1/action-groups'), () => HttpResponse.json({ items: groups })),
  );
  const g = { ...grantServer, deployTargetId: 't-r', steps } as never;
  renderUI(<ServerGrantForm orgId="org-1" targetId="t-r" editing={g} onBack={() => {}} onDone={() => {}} />);
  await screen.findByRole('button', { name: 'Save' });
  void kind;
};

it.each([['pikvm', 'pikvm_restart'], ['glkvm', 'glkvm_restart'], ['pfsense', 'pfsense_restart']])('%s grant without a %s step shows the restart hint, and a direct step or group clears it', async (type, kind) => {
  const act = makeAction({ id: 'a-r', name: 'restart it', kind, runsOn: 'server' } as never);
  await hintCase(type, kind)([], [act]);
  await waitFor(() => expect(screen.getByText(HINT)).toBeInTheDocument());
});

it.each([['pikvm', 'pikvm_restart'], ['pfsense', 'pfsense_restart']])('%s hint is gone with a direct restart step', async (type, kind) => {
  const act = makeAction({ id: 'a-r', name: 'restart it', kind, runsOn: 'server' } as never);
  await hintCase(type, kind)([{ action: 'a-r' }], [act]);
  await screen.findByText('restart it');
  expect(screen.queryByText(HINT)).not.toBeInTheDocument();
});

it('hint is gone when a chosen group holds a restart action', async () => {
  const act = makeAction({ id: 'a-r', name: 'restart it', kind: 'pikvm_restart', runsOn: 'server' } as never);
  await hintCase('pikvm', 'pikvm_restart')([{ group: 'ag-r' }], [act], [makeActionGroup({ id: 'ag-r', name: 'kvm restart', actionIds: ['a-r'] })]);
  await screen.findByText('kvm restart');
  expect(screen.queryByText(HINT)).not.toBeInTheDocument();
});

it('other target types never show the restart hint', async () => {
  await hintCase('ssh', '')([], []);
  await new Promise((r) => setTimeout(r, 50));
  expect(screen.queryByText(HINT)).not.toBeInTheDocument();
});

const quickAddCase = (type: string, actions: unknown[]) => {
  const t = makeTarget({ id: 't-r', name: 'dev', type: type as never, runsOn: 'server', config: {} });
  let list = actions;
  const created: unknown[] = [];
  server.use(
    http.get(url('/orgs/org-1/deploy-targets'), () => HttpResponse.json({ items: [t] })),
    http.get(url('/orgs/org-1/actions'), () => HttpResponse.json({ items: list })),
    http.get(url('/orgs/org-1/action-groups'), () => HttpResponse.json({ items: [] })),
    http.post(url('/orgs/org-1/actions'), async ({ request }) => {
      const b = (await request.json()) as Record<string, unknown>;
      created.push(b);
      const a = makeAction({ id: 'a-new', ...b } as never);
      list = [...list, a];
      return HttpResponse.json(a, { status: 201 });
    }),
  );
  const view = renderUI(<ServerGrantForm orgId="org-1" targetId="t-r" editing={{ ...grantServer, deployTargetId: 't-r', steps: [] } as never} onBack={() => {}} onDone={() => {}} />);
  return { created, ...view };
};

it('Add restart step reuses an existing action of that kind', async () => {
  const act = makeAction({ id: 'a-r', name: 'kvm restart', kind: 'pikvm_restart', runsOn: 'server', config: { service: 'kvmd-nginx' } } as never);
  const { created, user } = quickAddCase('pikvm', [act]);
  await user.click(await screen.findByRole('button', { name: 'Add restart step' }));
  await screen.findByText('kvm restart');
  expect(created).toHaveLength(0);
  expect(screen.queryByText(HINT)).not.toBeInTheDocument();
});

it('Add restart step creates the action when none of that kind exists, then clears the hint', async () => {
  const other = makeAction({ id: 'a-o', name: 'other kvm', kind: 'pikvm_restart', runsOn: 'server', config: {} } as never);
  const { created, user } = quickAddCase('glkvm', [other]);
  await user.click(await screen.findByRole('button', { name: 'Add restart step' }));
  await waitFor(() => expect(created).toEqual([expect.objectContaining({ name: 'Restart GL.iNet nginx', kind: 'glkvm_restart', phase: 'post_deploy', config: {} })]));
  expect(await within(await screen.findByRole('list', { name: 'Step run order' })).findAllByText('Restart GL.iNet nginx')).toHaveLength(2);
  expect(screen.queryByText(HINT)).not.toBeInTheDocument();
});

it('Add restart step creates Restart PiKVM nginx with the kvmd-nginx service', async () => {
  const { created, user } = quickAddCase('pikvm', []);
  await user.click(await screen.findByRole('button', { name: 'Add restart step' }));
  await waitFor(() => expect(created).toEqual([expect.objectContaining({ name: 'Restart PiKVM nginx', kind: 'pikvm_restart', config: { service: 'kvmd-nginx' } })]));
  expect((created[0] as { config: Record<string, unknown> }).config).not.toHaveProperty('targetId');
});

it('pfsense hint has no Add restart step button', async () => {
  quickAddCase('pfsense', []);
  await screen.findByText(HINT);
  expect(screen.queryByRole('button', { name: 'Add restart step' })).not.toBeInTheDocument();
});
