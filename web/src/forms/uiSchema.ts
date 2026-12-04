import type { ErrorSchema, RJSFSchema, UiSchema } from '@rjsf/utils';
import { UNCHANGED } from '@/api/types';

// Provider JSON Schemas (internal/challenge/schemas/*.json) add two
// non-standard keywords Ajv ignores (strict: false, see SchemaForm.tsx):
// `secret` marks a write-only credential field, `serverPath` marks a field
// the server derives itself and 422s if the client sends it (preflight A10).
type Prop = RJSFSchema & { secret?: boolean; serverPath?: boolean; format?: string };

// An array of plain strings (no `items.enum`) maps to the ListInput chip
// widget (theme/fields.tsx's `listArray` field) instead of RJSF's default
// per-item add/remove rows.
function isPlainStringArray(p: Prop): boolean {
  const items = p.items;
  return p.type === 'array' && typeof items === 'object' && !Array.isArray(items) && items.type === 'string' && items.enum === undefined;
}

// The SSH target's `files`: an array of {path, content, mode} objects maps to
// the structured SshFilesField instead of RJSF's default per-item rows.
function isSshFileList(p: Prop): boolean {
  const items = p.items;
  if (p.type !== 'array' || typeof items !== 'object' || Array.isArray(items) || typeof items.properties !== 'object') return false;
  return ['path', 'content', 'mode'].every((k) => k in items.properties!);
}

// An object field keyed by an arbitrary name (`patternProperties`/
// `additionalProperties`, no fixed `properties`) — the webhook notifier's
// `headers` (internal/notify/webhook.schema.json) — maps to the ChannelSheet's
// HeadersField (name/value rows) instead of RJSF's default per-property
// ObjectField, which has no way to add or name a property at all.
function isHeaderMap(p: Prop): boolean {
  if (p.type !== 'object' || p.properties) return false;
  if (typeof p.patternProperties === 'object') return true;
  const ap = p.additionalProperties;
  return typeof ap === 'object' && ap.type === 'string';
}

// The REST target's `extract`: a map of name -> {from, path}.
function isExtractMap(p: Prop): boolean {
  const ap = p.additionalProperties;
  if (p.type !== 'object' || p.properties || typeof ap !== 'object' || typeof ap.properties !== 'object') return false;
  return 'from' in ap.properties && 'path' in ap.properties;
}

// The REST target's `steps`: an array of {role, method, path, ...} objects.
function isStepList(p: Prop): boolean {
  const items = p.items;
  if (p.type !== 'array' || typeof items !== 'object' || Array.isArray(items) || typeof items.properties !== 'object') return false;
  return ['role', 'method', 'path'].every((k) => k in items.properties!);
}

// The field a CA bundle's Fetch prefills its server from: the provider's own
// address field (targets' url, AD CS's cepUrl, Vault's address, ntfy's
// server, Home Assistant's baseUrl), else the first `format: uri` field.
const URL_KEYS = ['url', 'cepUrl', 'address', 'server', 'baseUrl'];

function urlKeyOf(schema: RJSFSchema): string | undefined {
  const ps = props(schema);
  return URL_KEYS.find((k) => ps.some(([key]) => key === k)) ?? ps.find(([, p]) => p.type === 'string' && p.format === 'uri')?.[0];
}

function props(schema: RJSFSchema): [string, Prop][] {
  return Object.entries(schema.properties ?? {}).filter((e): e is [string, Prop] => typeof e[1] === 'object');
}

export function secretKeys(schema: RJSFSchema): string[] {
  return props(schema)
    .filter(([, p]) => p.secret === true)
    .map(([k]) => k);
}

/** Property keys the server derives itself; the API 422s if the client sends one (preflight A10). */
export function serverPathKeys(schema: RJSFSchema): string[] {
  return props(schema)
    .filter(([, p]) => p.serverPath === true)
    .map(([k]) => k);
}

// snake_case / SCREAMING_SNAKE_CASE / camelCase -> "Title Case", keeping
// short (<=3 char) runs upper-cased so acronyms (API, ID, URL, TTL, ...)
// read naturally. Only used as a fallback when the schema has no title.
function humanize(key: string): string {
  const spaced = key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .trim();
  return spaced
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => (w.length <= 3 ? w.toUpperCase() : w.charAt(0).toUpperCase() + w.slice(1).toLowerCase()))
    .join(' ');
}

// UI conventions (7B): a machine value (path, URL, mount) reads better in
// the mono font — either by format (a URI) or by key name, including a
// `...Pem` suffix (e.g. vault-kv's keys.key holds a PEM field name, not the
// PEM itself, but still a filename-shaped machine value).
const MONO_KEY = /^(dir|path|pathPrefix|mount|url|acmeServiceUrl)$|Pem$/;

function isMonoKey(key: string, p: Prop): boolean {
  return p.type === 'string' && (p.format === 'uri' || MONO_KEY.test(key));
}

// x-order -> ui:order, keeping only present names and letting '*' catch the rest.
function orderOf(schema: RJSFSchema): string[] | undefined {
  const order = (schema as { 'x-order'?: unknown })['x-order'];
  if (!Array.isArray(order)) return undefined;
  const present = new Set(Object.keys(schema.properties ?? {}));
  const keys = order.filter((k): k is string => typeof k === 'string' && present.has(k));
  return keys.length > 0 ? [...keys, '*'] : undefined;
}

function addLabelOf(key: string): string | undefined {
  return { query: 'Add parameter', form: 'Add field' }[key];
}

/**
 * The uiSchema entry for one property, at any depth. Secret routing and
 * serverPath hiding only apply at depth 0 (a nested object is a structured
 * value, not a credential); every other rule applies everywhere, and an
 * object with `properties` (or an array of them) recurses.
 */
function uiFor(key: string, p: Prop, parent: RJSFSchema, depth: number, stored: Set<string>, parentKey: string | undefined): UiSchema | undefined {
  if (depth === 0 && p.serverPath === true) return { 'ui:widget': 'hidden' };
  const base: Record<string, unknown> = {};
  if (typeof p.title !== 'string' || p.title === '') base['ui:title'] = humanize(key);
  const example = Array.isArray(p.examples) && typeof p.examples[0] === 'string' ? p.examples[0] : undefined;
  if (example) base['ui:placeholder'] = example;
  else if (typeof p.default === 'string' && p.default !== '') base['ui:placeholder'] = p.default;

  const siblings = props(parent);
  if (depth === 0 && p.secret === true) {
    return { ...base, 'ui:widget': 'secret', 'ui:options': { stored: stored.has(key), ...(p.format === 'private-key' ? { multiline: true } : {}) } };
  }
  if (p.type === 'string' && p.format === 'pem-bundle') {
    const urlKey = urlKeyOf(parent);
    return { ...base, 'ui:widget': 'caBundle', ...(urlKey ? { 'ui:options': { urlKey } } : {}) };
  }
  if (p.type === 'string' && p.format === 'ssh-host-key') {
    const has = (k: string) => key !== k && siblings.some(([n]) => n === k);
    const hostKey = ['host', 'url'].find(has);
    const portKey = ['port', 'sshPort'].find(has);
    return { ...base, 'ui:widget': 'sshHostKey', 'ui:options': { ...(hostKey ? { hostKey } : {}), ...(portKey ? { portKey } : {}) } };
  }
  if (p.type === 'string' && (p.format === 'textarea' || (p.maxLength ?? 0) > 200)) return { ...base, 'ui:widget': 'textarea' };
  if (isSshFileList(p)) return { ...base, 'ui:field': 'sshFiles', 'ui:hideError': true };
  if (isStepList(p)) {
    // Template names (resolved via registry.templates), not components; UiSchema types them as components.
    const items: Record<string, unknown> = { ...uiForObject(p.items as RJSFSchema, depth + 1, stored, key, {}), 'ui:ObjectFieldTemplate': 'RestStep' };
    return { ...base, 'ui:ArrayFieldTemplate': 'StepCards', 'ui:ArrayFieldItemTemplate': 'StepCard', items } as unknown as UiSchema;
  }
  if (isPlainStringArray(p)) return { ...base, 'ui:field': 'listArray' };
  if (isExtractMap(p)) return { ...base, 'ui:field': 'restExtract' };
  if (isHeaderMap(p)) {
    const addLabel = addLabelOf(key);
    const caseSensitive = key === 'query' || key === 'form';
    const opts = { ...(addLabel ? { addLabel } : {}), ...(caseSensitive ? { caseSensitive } : {}) };
    return { ...base, 'ui:field': 'headers', ...(Object.keys(opts).length > 0 ? { 'ui:options': opts } : {}) };
  }
  if (parentKey === 'keys' && p.type === 'string') return { ...base, 'ui:options': { mono: true } };
  if (isMonoKey(key, p)) return { ...base, 'ui:options': { mono: true } };
  if (p.type === 'object' && typeof p.properties === 'object') {
    if (key === 'expectedStatus') base['ui:classNames'] = 'grid gap-3 sm:grid-cols-2';
    return uiForObject(p, depth + 1, stored, key, base);
  }
  if (p.type === 'array' && typeof p.items === 'object' && !Array.isArray(p.items) && typeof p.items.properties === 'object') {
    const items = uiForObject(p.items, depth + 1, stored, key, {});
    return Object.keys(items).length > 0 ? { ...base, items } : Object.keys(base).length > 0 ? base : undefined;
  }
  return Object.keys(base).length > 0 ? base : undefined;
}

function uiForObject(schema: RJSFSchema, depth: number, stored: Set<string>, key: string, base: Record<string, unknown>): UiSchema {
  const out: UiSchema = { ...base };
  const order = orderOf(schema);
  if (order) out['ui:order'] = order;
  for (const [k, sub] of props(schema)) {
    const entry = uiFor(k, sub, schema, depth, stored, key);
    if (entry) out[k] = entry;
  }
  return out;
}

/**
 * Builds the uiSchema for a provider config form: routes `secret: true`
 * fields to the secret widget with their own stored flag (controller
 * ruling: no global "has secrets" boolean — `storedSecrets` names the
 * fields that already have a value, mirroring `DNSCredential.storedSecrets`),
 * hides `serverPath` fields the API derives itself (and 422s if sent), marks
 * machine values (mono keys, see `isMonoKey`) and every string field nested
 * under a `keys` object mono (vault-kv's document field names — UI
 * conventions, replacing the old per-type `uiSchemaOverrides` block), and
 * falls back to a humanized label / an example or string default as a
 * placeholder when the schema doesn't supply a title / examples.
 */
export function buildUiSchema(schema: RJSFSchema, opts: { storedSecrets?: string[] } = {}): UiSchema {
  const stored = new Set(opts.storedSecrets ?? []);
  const ui: UiSchema = { 'ui:submitButtonOptions': { norender: true } };
  // The API sends `properties` alphabetized (Go map) plus `x-order` with the
  // author's order; RJSF rejects names absent from the schema (e.g. fields a
  // saved credential hides), so keep only present ones and let '*' catch the rest.
  const rootOrder = orderOf(schema);
  if (rootOrder) ui['ui:order'] = rootOrder;
  for (const [key, p] of props(schema)) {
    const entry = uiFor(key, p, schema, 0, stored, undefined);
    if (entry) ui[key] = entry;
  }
  return ui;
}

/**
 * Seeds untouched stored secrets with the unchanged sentinel so a caller
 * that starts formData from the credential's own config never drops one on
 * submit. Secrets not listed in `storedSecrets` are new and stay write-only
 * (left absent until the caller types a value).
 */
export function withSecretSentinels(schema: RJSFSchema, value: Record<string, unknown>, storedSecrets: string[] = []): Record<string, unknown> {
  const secrets = new Set(secretKeys(schema));
  const out = { ...value };
  for (const k of storedSecrets) {
    if (secrets.has(k) && (out[k] === undefined || out[k] === null || out[k] === '')) out[k] = UNCHANGED;
  }
  return out;
}

/**
 * Maps a failed save's error message to the schema property it names (fix
 * round 1, Take now #6) — the plain settings sections (general, backup,
 * authentication) 422 with `Detail: err.Error()` from their own JSON Schema
 * checks (internal/authn/settings.go's checkAuthSettings, etc.), which name
 * their offending field by its exact JSON key (`"trustedProxies: ... is not
 * an IP address or CIDR"`, `"issuer and clientId are required..."`) but
 * don't follow the structured "Invalid <field>" title format the richer
 * issuance-defaults form parses (issuanceFields.ts's fieldFromTitle). This
 * scans the message for the first property key that appears as a whole
 * word, longest key first so one field's name can't shadow another's (e.g.
 * both `issuer` and `issuerCA` present). Returns `null` when no field name
 * appears, so the caller falls back to a toast alone — the message still
 * names the field, just not next to it.
 */
export function fieldErrorFromMessage(schema: RJSFSchema, message: string): ErrorSchema | null {
  const keys = Object.keys(schema.properties ?? {}).sort((a, b) => b.length - a.length);
  for (const key of keys) {
    // `ErrorSchema`'s mapped type (`[key in keyof T]?: ErrorSchema<T[key]>`
    // for the default `T = any`) makes TS see every string key, including
    // this literal object's own `__errors`, as needing to satisfy that
    // recursive shape too — an RJSF typing quirk unrelated to the actual
    // runtime shape (`{ [field]: { __errors: string[] } }`), which is
    // exactly what Form's own `extraErrors` prop expects.
    if (new RegExp(`\\b${key}\\b`).test(message)) return { [key]: { __errors: [message] } } as ErrorSchema;
  }
  return null;
}

// Fields that read better across both columns of a two-column form.
const WIDE_KEY = /^(path\w*|\w+Path|url|endpoint|argv|command|hosts|bundle|caBundle|description|notes)$/;

/** Whether a property spans both columns of a `columns={2}` SchemaForm. */
export function isWideField(key: string, p: RJSFSchema, ui: UiSchema | undefined): boolean {
  const opts = (ui?.['ui:options'] ?? {}) as { wide?: boolean; multiline?: boolean };
  if (opts.wide === true || opts.multiline === true) return true;
  if (p.type === 'array' || p.type === 'object') return true;
  const widget = ui?.['ui:widget'];
  if (widget === 'textarea' || widget === 'caBundle' || widget === 'sshHostKey') return true;
  if (ui?.['ui:field']) return true;
  if (p.type === 'string' && p.format === 'uri') return true;
  return p.type === 'string' && (WIDE_KEY.test(key) || URL_KEYS.includes(key));
}
