import { http, HttpResponse } from 'msw';
import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { CREDENTIAL_KIND_LABEL } from '@/api/queries/deployCredentials';
import { server } from '@/test/server';
import {
  authHandlers, ca, caAdcs, caLocal, cloudflare, deployCredentialKinds, glkvmSchema, keysStatic, makeAction, makeCert, makeChannel,
  makeClient, makeDeployCredential, makeGrant, makeLayout, makeMonitor, makeTarget, metaActions, metaNotifiers, metaSigners, org,
  pikvmSchema, presets, restSchema, route53, sshSchema, testSecretSchema, traefikSchema, url, vaultKvSchema,
} from '@/test/fixtures';
import { apiSchema } from '@/test/apiSchema';
import { renderRoute } from '@/test/render';

// Every create / edit form: type two characters into each enabled text input
// and require the same element to stay connected and focused. A field that
// remounts as the form re-renders takes only one character per click.
const targetSchemas = [traefikSchema, vaultKvSchema, testSecretSchema, sshSchema, restSchema, pikvmSchema, glkvmSchema];
const step = { name: 'login', role: 'call', method: 'POST', path: '', bodyType: 'form', form: { k: 'v' }, query: { q: '1' }, headers: { H: 'v' }, extract: { token: { from: 'json', path: '/a' } } };
const targetConfig: Record<string, Record<string, unknown>> = {
  ssh: { host: 'h', username: 'root', hostKey: 'ssh-ed25519 AAAA', files: [{ path: '/a', content: 'key', mode: '0600' }] },
  rest: { url: 'https://x', headers: { H: 'v' }, steps: [step, { ...step, bodyType: 'multipart', parts: [{ name: 'a', value: 'b' }] }, { ...step, bodyType: 'json', body: '{}' }] },
};
const targets = targetSchemas.map((t) => makeTarget({ id: `t-${t.code}`, name: t.code, type: t.code as never, runsOn: t.runsOn === 'agent' ? 'agent' : 'server', config: targetConfig[t.code] ?? {} }));

const str = (title: string, extra: object = {}) => ({ type: 'string', title, ...extra });
const list = (title: string) => ({ type: 'array', title, items: { type: 'string' } });
const settingsSchemas: Record<string, Record<string, object>> = {
  general: { baseUrl: str('Base URL', { format: 'uri' }) },
  authentication: { issuer: str('Issuer URL'), clientId: str('Client ID', { maxLength: 200 }), clientSecret: str('Client secret', { secret: true }), scopes: list('Scopes'), sessionTtlHours: { type: 'integer', title: 'Session lifetime' } },
  agents: { agentUrl: str('Agent URL'), listenerNames: list('Listener names'), heartbeatSeconds: { type: 'integer', title: 'Heartbeat' } },
  backup: { retainCount: { type: 'integer', title: 'Retain' }, directory: str('Directory') },
  vault: { address: str('Address', { format: 'uri' }), token: str('Token', { secret: true }), caPem: str('CA bundle', { maxLength: 65536 }) },
  smtp: { host: str('Host'), port: { type: 'integer', title: 'Port' }, password: str('Password', { secret: true }) },
  notifications: { timeoutSeconds: { type: 'integer', title: 'Timeout' }, allowedHosts: list('Allowed hosts') },
  prometheus: { token: str('Scrape token', { secret: true }) },
};

const actions = metaActions.map((k) => makeAction({ id: `a-${k.code}`, name: k.code, kind: k.code as never, runsOn: k.runsOn, config: {} }));

beforeEach(() => {
  const json = (path: string, body: unknown) => http.get(url(path), () => HttpResponse.json(body as never));
  server.use(
    ...authHandlers({ authed: true }),
    json('/meta/schemas', { dnsProviders: [cloudflare, route53], deployTargets: targetSchemas, deployCredentials: deployCredentialKinds, notifiers: metaNotifiers, signers: metaSigners, actions: metaActions }),
    json('/meta/ca-presets', presets),
    ...Object.entries(settingsSchemas).map(([section, properties]) =>
      json(`/settings/${section}`, { section, schema: apiSchema({ type: 'object', properties }), value: {}, stored: null, storedSecrets: [] }),
    ),
    json('/orgs/org-1/deploy-targets', { items: targets }),
    json('/orgs/org-1/deploy-credentials', [makeDeployCredential()]),
    json('/orgs/org-1/cas', [ca, caLocal, caAdcs]),
    json('/orgs/org-1/dns-credentials', [{ id: 'd-1', orgId: org.id, name: 'cf', providerCode: 'cloudflare', config: {}, storedSecrets: [], createdAt: '', updatedAt: '' }]),
    json('/orgs/org-1/acme-accounts', []),
    json('/orgs/org-1/channels', [makeChannel()]),
    json('/orgs/org-1/monitors', [makeMonitor()]),
    json('/orgs/org-1/layouts', { items: [makeLayout({ id: 'l-1' })] }),
    json('/orgs/org-1/actions', { items: actions }),
    json('/orgs/org-1/certificates', { items: [makeCert()], nextCursor: null }),
    json('/orgs/org-1/certificates/c-1', makeCert()),
    json('/orgs/org-1/clients', { items: [makeClient()], nextCursor: null }),
    json('/orgs/org-1/clients/cl-1', makeClient()),
    json('/orgs/org-1/clients/cl-1/grants', { items: [makeGrant()] }),
    json('/orgs/org-1/issuance-defaults', {}),
    json('/orgs/org-1/issuance-defaults/effective', {}),
    json('/settings/issuance_defaults', { section: 'issuance_defaults', schema: {}, value: {}, stored: null, storedSecrets: [] }),
    json('/role-bindings', { items: [] }),
    json('/api-keys', { items: [] }),
    json('/orgs/org-1/role-bindings', { items: [] }),
    json('/group-mappings', { items: [] }),
    json('/keys/status', keysStatic),
  );
});

const TYPED = new Set(['text', 'password', 'email', 'url', 'search', 'number', 'textarea']);

type User = ReturnType<typeof renderRoute>['user'];

/** Types into every input, including ones that only appear along the way. */
async function sweep(user: User, root: HTMLElement) {
  const done = new Set<Element>();
  const lost: string[] = [];
  for (;;) {
    const el = [...root.querySelectorAll<HTMLInputElement>('input, textarea')].find((e) => !done.has(e) && TYPED.has(e.type) && !e.disabled && !e.readOnly);
    if (!el) break;
    done.add(el);
    const name = el.getAttribute('aria-label') ?? el.labels?.[0]?.textContent ?? el.id ?? el.placeholder;
    await user.click(el);
    await user.keyboard(el.type === 'number' ? '12' : 'ab');
    if (!el.isConnected || document.activeElement !== el) lost.push(name);
  }
  return { lost, count: done.size };
}

const click = (name: string | RegExp, role = 'button') => async (user: User, root: () => HTMLElement) => {
  // A recently used provider is listed twice; either entry will do.
  await user.click((await within(root()).findAllByRole(role, { name }))[0]!);
};
type Step = ReturnType<typeof click>;
type Case = [name: string, path: string, min: number, ...steps: Step[]];

const cases: Case[] = [
  ['login', '/login', 1],
  ['setup wizard', '/setup', 1],
  ...['cloudflare', 'route53'].map((p): Case => [`DNS credential ${p}`, '/o/acme/issuers/dns', 2, click('Add credential'), click(p === 'cloudflare' ? /Cloudflare/ : /Route 53/, 'option')]),
  ['DNS credential edit', '/o/acme/issuers/dns', 2, click('Edit cf')],
  ['CA acme', '/o/acme/issuers/cas?edit=new', 1],
  ...['localca', 'vaultpki', 'adcs'].map((k): Case => [`CA ${k}`, `/o/acme/issuers/cas?edit=new&kind=${k}`, 2]),
  ['CA edit adcs', '/o/acme/issuers/cas?edit=ca-adcs-1', 2],
  ...metaNotifiers.map((n): Case => [`channel ${n.code}`, '/o/acme/alerts/channels?edit=new', 1, click(new RegExp(`^${n.name}`), 'radio')]),
  ['channel edit', '/o/acme/alerts/channels?edit=ch-1', 1],
  ...metaActions.map((k): Case => [`action ${k.code}`, `/o/acme/delivery/actions?edit=a-${k.code}`, 1]),
  ['action group', '/o/acme/delivery/actions?tab=groups', 1, click('New group')],
  ['layout new', '/o/acme/delivery/layouts/new', 2, click('Add file')],
  ['layout edit', '/o/acme/delivery/layouts/l-1/edit', 2],
  ...targetSchemas.map((t): Case => [`target ${t.code}`, `/o/acme/delivery/targets/t-${t.code}/edit`, 2]),
  ['target new', '/o/acme/delivery/targets/new', 1],
  ...deployCredentialKinds.map((k): Case => [`deploy credential ${k.code}`, '/o/acme/delivery/credentials', 2, click('Add credential'), click(CREDENTIAL_KIND_LABEL[k.code]!, 'radio')]),
  ['monitor new', '/o/acme/alerts/monitors/new', 2],
  ['monitor edit', '/o/acme/alerts/monitors/mon-1/edit', 2],
  ['client grant', '/o/acme/clients/cl-1/certificates?grant=new', 0],
  ['client settings', '/o/acme/clients/cl-1/settings', 1],
  ['client enroll', '/o/acme/clients/new', 1],
  ['role binding', '/settings/access?tab=bindings', 0, click('Add binding')],
  ['API key', '/settings/access?tab=keys', 1, click('New API key')],
  ['organization', '/settings/general', 1, click('New organization')],
  ...['general', 'authentication', 'agents', 'backup', 'integrations'].map((s): Case => [`settings ${s}`, `/settings/${s}`, 1]),
  ['issuance defaults', '/settings/issuance-defaults?scope=global', 0],
  ['certificate wizard', '/o/acme/certificates/new', 1],
  ['certificate edit', '/o/acme/certificates/c-1/edit', 1],
  ['certificate upload', '/o/acme/certificates/upload', 1],
  ['certificate import', '/o/acme/certificates/import', 0],
];

it.each(cases)('%s keeps focus while typing', async (_name, path, min, ...steps) => {
  if (path === '/login' || path === '/setup') server.use(...authHandlers({ authed: false, needsSetup: path === '/setup' }));
  const { user, container } = renderRoute(path);
  await waitFor(() => expect(container.querySelector('h1, h2, input')).not.toBeNull());
  const dialog = () => screen.queryAllByRole('dialog').at(-1) ?? container;
  for (const s of steps) await s(user, dialog);
  // Lazy sections and their data arrive after the heading.
  await waitFor(() => expect(dialog().querySelectorAll('input, textarea').length).toBeGreaterThanOrEqual(min));
  await new Promise((r) => setTimeout(r, 150));
  const result = await sweep(user, dialog());
  expect(result.lost).toEqual([]);
  expect(result.count).toBeGreaterThanOrEqual(min);
}, 30_000);
