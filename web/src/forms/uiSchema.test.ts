import { expect, it } from 'vitest';
import type { RJSFSchema } from '@rjsf/utils';
import { UNCHANGED } from '@/api/types';
import { cloudflare, route53 } from '@/test/fixtures';
import { buildUiSchema, secretKeys, withSecretSentinels } from './uiSchema';

const schema = cloudflare.schema as RJSFSchema;

it('finds secret fields', () => {
  expect(secretKeys(schema)).toEqual(['CF_API_KEY', 'CF_DNS_API_TOKEN', 'CF_ZONE_API_TOKEN', 'CLOUDFLARE_API_KEY']);
});

it('routes each secret to the secret widget with its own stored flag, and hides the submit button', () => {
  const ui = buildUiSchema(schema, { storedSecrets: ['CF_DNS_API_TOKEN'] });
  expect(ui.CF_DNS_API_TOKEN).toEqual({ 'ui:widget': 'secret', 'ui:options': { stored: true } });
  expect(ui.CF_ZONE_API_TOKEN).toEqual({ 'ui:widget': 'secret', 'ui:options': { stored: false } });
  expect(ui['ui:submitButtonOptions']).toEqual({ norender: true });
});

it('hides serverPath fields the server derives itself', () => {
  const ui = buildUiSchema(route53.schema as RJSFSchema, { storedSecrets: ['secretAccessKey'] });
  expect(ui.credentialsFile).toEqual({ 'ui:widget': 'hidden' });
  expect(ui.secretAccessKey).toEqual({ 'ui:widget': 'secret', 'ui:options': { stored: true } });
});

it('humanizes a label when the schema has no title', () => {
  const s = { type: 'object', properties: { CF_API_EMAIL: { type: 'string' } } } as unknown as RJSFSchema;
  expect(buildUiSchema(s).CF_API_EMAIL).toEqual({ 'ui:title': 'CF API Email' });
});

it('fills only the listed stored secrets with the unchanged sentinel; new secrets stay absent', () => {
  expect(withSecretSentinels(schema, { CLOUDFLARE_TTL: '300' }, ['CF_DNS_API_TOKEN'])).toEqual({
    CLOUDFLARE_TTL: '300',
    CF_DNS_API_TOKEN: UNCHANGED,
  });
});

// Fix round 1 (Important #3): the authentication schema's `scopes` and
// `trustedProxies` are plain arrays of `string` with no `items.enum` —
// route them to the ListInput chip field, not RJSF's default per-item rows.
it('routes a plain array-of-string field to the ListInput field, not an array-of-enum', () => {
  const s = {
    type: 'object',
    properties: {
      trustedProxies: { type: 'array', title: 'Trusted proxies', items: { type: 'string' } },
      scopes: { type: 'array', title: 'Scopes', items: { type: 'string', enum: ['openid', 'profile'] } },
    },
  } as unknown as RJSFSchema;
  const ui = buildUiSchema(s);
  expect(ui.trustedProxies).toEqual({ 'ui:field': 'listArray' });
  // An array of `enum` items is a multi-select (ChipSet via SelectWidget),
  // not the free-text ListInput — must not also get routed here.
  expect(ui.scopes?.['ui:field']).not.toBe('listArray');
});

// Fix round 1 (Important #3): clientId's maxLength (200) sits at the
// textarea threshold (`> 200`), so it must stay a single-line input per
// Task 1C's uiSchema rule (textarea only strictly above 200).
it('keeps a maxLength-200 string field a single-line input, not a textarea', () => {
  const s = { type: 'object', properties: { clientId: { type: 'string', title: 'Client ID', maxLength: 200 } } } as unknown as RJSFSchema;
  expect(buildUiSchema(s).clientId).toBeUndefined();
});

// 7B Task 1 (UI conventions "Mono keys"): a URI-format field, a field whose
// key matches the mono-key pattern, and every string nested under a `keys`
// object (vault-kv's document field names) all render in the mono font —
// replacing TargetSheet's old per-type `uiSchemaOverrides` block.
it('mono by key', () => {
  const s = {
    type: 'object',
    properties: {
      acmeServiceUrl: { type: 'string', format: 'uri', title: 'ACME service URL' },
      dir: { type: 'string', title: 'Directory' },
      name: { type: 'string', title: 'Name' },
      keys: {
        type: 'object',
        title: 'Document fields',
        properties: { fullchain: { type: 'string', title: 'Fullchain field' }, cert: { type: 'string', title: 'Certificate field' } },
      },
    },
  } as unknown as RJSFSchema;
  const ui = buildUiSchema(s);
  expect(ui.acmeServiceUrl).toEqual({ 'ui:options': { mono: true } });
  expect(ui.dir).toEqual({ 'ui:options': { mono: true } });
  expect(ui.name).toBeUndefined();
  expect(ui.keys).toEqual({ fullchain: { 'ui:options': { mono: true } }, cert: { 'ui:options': { mono: true } } });
});

it('default becomes placeholder', () => {
  const s = { type: 'object', properties: { mount: { type: 'string', title: 'Mount', default: 'secret' } } } as unknown as RJSFSchema;
  const ui = buildUiSchema(s);
  expect(ui.mount).toEqual({ 'ui:placeholder': 'secret', 'ui:options': { mono: true } });
});

// Task 3 (Phase 6B): the webhook notifier's `headers` property is an object
// keyed by header name (patternProperties, additionalProperties: false, no
// fixed `properties`) — it must route to the ChannelSheet's HeadersField,
// not RJSF's default per-property ObjectField.
it('headers maps to HeadersField', () => {
  const s = {
    type: 'object',
    properties: {
      headers: {
        type: 'object',
        title: 'Extra headers',
        maxProperties: 20,
        additionalProperties: false,
        patternProperties: { '^[A-Za-z0-9-]{1,64}$': { type: 'string', maxLength: 1024 } },
      },
    },
  } as unknown as RJSFSchema;
  expect(buildUiSchema(s).headers).toEqual({ 'ui:field': 'headers' });
});

it('renders a pem-bundle field as a multi-line widget even when short', () => {
  const s = { type: 'object', properties: { caPem: { type: 'string', format: 'pem-bundle' } } } as unknown as RJSFSchema;
  expect(buildUiSchema(s).caPem).toMatchObject({ 'ui:widget': 'caBundle' });
});

it('points a pem-bundle field at its form URL field for Fetch', () => {
  const s = { type: 'object', properties: { cepUrl: { type: 'string', format: 'uri' }, caBundlePem: { type: 'string', format: 'pem-bundle' } } } as unknown as RJSFSchema;
  expect(buildUiSchema(s).caBundlePem).toMatchObject({ 'ui:options': { urlKey: 'cepUrl' } });
  const t = { type: 'object', properties: { endpoint: { type: 'string', format: 'uri' }, caPem: { type: 'string', format: 'pem-bundle' } } } as unknown as RJSFSchema;
  expect(buildUiSchema(t).caPem).toMatchObject({ 'ui:options': { urlKey: 'endpoint' } });
});

it('routes an ssh-host-key field to the host key widget with its host and port fields', () => {
  const f = { type: 'string', format: 'ssh-host-key' };
  const a = { type: 'object', properties: { host: { type: 'string' }, port: { type: 'integer' }, hostKey: f } } as unknown as RJSFSchema;
  expect(buildUiSchema(a).hostKey).toMatchObject({ 'ui:widget': 'sshHostKey', 'ui:options': { hostKey: 'host', portKey: 'port' } });
  const b = { type: 'object', properties: { url: { type: 'string', format: 'uri' }, hostKey: f } } as unknown as RJSFSchema;
  expect(buildUiSchema(b).hostKey).toMatchObject({ 'ui:widget': 'sshHostKey', 'ui:options': { hostKey: 'url' } });
});

it('routes a private-key secret to a multiline secret widget; a plain password stays single-line', () => {
  const s = {
    type: 'object',
    properties: { privateKey: { type: 'string', format: 'private-key', secret: true }, password: { type: 'string', secret: true } },
  } as unknown as RJSFSchema;
  const ui = buildUiSchema(s);
  expect(ui.privateKey).toMatchObject({ 'ui:widget': 'secret', 'ui:options': { stored: false, multiline: true } });
  expect(ui.password).toMatchObject({ 'ui:widget': 'secret', 'ui:options': { stored: false } });
});

it('routes an array of {path, content, mode} objects to the sshFiles field; plain string arrays stay listArray', () => {
  const s = {
    type: 'object',
    properties: {
      files: { type: 'array', items: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' }, mode: { type: 'string' } } } },
      tags: { type: 'array', items: { type: 'string' } },
    },
  } as unknown as RJSFSchema;
  const ui = buildUiSchema(s);
  expect(ui.files).toMatchObject({ 'ui:field': 'sshFiles' });
  expect(ui.tags).toMatchObject({ 'ui:field': 'listArray' });
});

// REST target: nested step objects get the same routing as top-level fields.
const restLike = {
  type: 'object',
  'x-order': ['url', 'headers', 'steps'],
  properties: {
    url: { type: 'string', format: 'uri', title: 'URL' },
    headers: { type: 'object', title: 'Headers', additionalProperties: { type: 'string' } },
    steps: {
      type: 'array',
      title: 'Steps',
      items: {
        type: 'object',
        'x-order': ['name', 'method', 'path', 'query', 'body', 'extract', 'token'],
        properties: {
          name: { type: 'string', title: 'Name' },
          method: { type: 'string', title: 'Method', enum: ['GET', 'POST'] },
          role: { type: 'string', title: 'Role', enum: ['call', 'deploy', 'check'] },
          path: { type: 'string', title: 'Path' },
          query: { type: 'object', title: 'Query', additionalProperties: { type: 'string' } },
          body: { type: 'string', format: 'textarea', title: 'Body' },
          token: { type: 'string', secret: true, title: 'Token' },
          extract: {
            type: 'object',
            title: 'Extract',
            additionalProperties: { type: 'object', properties: { from: { type: 'string' }, path: { type: 'string' } } },
          },
        },
      },
    },
  },
} as unknown as RJSFSchema;

it('recurses into array items: nested textarea, string maps, extract map, order and secrets', () => {
  const ui = buildUiSchema(restLike);
  const items = ui.steps.items;
  expect(items.body).toMatchObject({ 'ui:widget': 'textarea' });
  expect(items.query).toMatchObject({ 'ui:field': 'headers', 'ui:options': { addLabel: 'Add parameter', caseSensitive: true } });
  expect(items.extract).toMatchObject({ 'ui:field': 'restExtract' });
  expect(items['ui:order']).toEqual(['name', 'method', 'path', 'query', 'body', 'extract', 'token', '*']);
  expect(items.token).toBeUndefined();
  expect(ui.headers).toEqual({ 'ui:field': 'headers' });
  expect(ui.url).toEqual({ 'ui:options': { mono: true } });
});

it('routes a step list to the card templates', () => {
  const ui = buildUiSchema(restLike);
  expect(ui.steps).toMatchObject({ 'ui:ArrayFieldTemplate': 'StepCards', 'ui:ArrayFieldItemTemplate': 'StepCard' });
  expect(ui.steps.items['ui:ObjectFieldTemplate']).toBe('RestStep');
});
