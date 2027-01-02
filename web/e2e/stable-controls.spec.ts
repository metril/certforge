import { readFileSync } from 'node:fs';
import { expect, signInLocal, test } from './auth';
import { E2E } from './env';
import { setTheme } from './screens';
import type { Locator, Page } from '@playwright/test';

// Controls must not resize or move when a value is picked or cleared, and a
// text field must keep focus while typing. jsdom has no layout, so this runs
// over every form and filter bar in a real browser.

const O = `/o/${E2E.orgSlug}`;
type Screen = { name: string; path: string; open?: (page: Page) => Promise<void> };
const press = (name: string | RegExp) => async (page: Page) => {
  await page.getByRole('button', { name }).first().click();
};
/** Clicks an option directly: its popover is still animating, which a pointer click would wait on. */
const choose = async (option: Locator) => {
  await expect(option).toBeVisible();
  await option.evaluate((n: HTMLElement) => n.click());
};
/** A multi-select stays open after a pick, and a fading tooltip swallows Escape until it is gone. */
const closeList = (page: Page) =>
  expect(async () => {
    const list = page.locator('[data-slot=popover-content][data-state=open]');
    if ((await list.count()) > 0) await page.keyboard.press('Escape');
    await expect(list).toHaveCount(0, { timeout: 200 });
  }).toPass({ timeout: 5_000 });
/** Fields side by side must share a height and a center line; a pixel or two off reads as sloppy. */
const level = (page: Page) =>
  page.evaluate(() => {
    const scope = Array.from(document.querySelectorAll('[role=dialog]')).at(-1) ?? document.querySelector('main') ?? document.body;
    const all = Array.from(scope.querySelectorAll<HTMLElement>('input:not([type=file],[type=checkbox]),[role=combobox],[role=group]:has(>[role=radio]),[role=radiogroup]'))
      .map((e) => ({ name: e.getAttribute('aria-label') ?? (e as HTMLInputElement).labels?.[0]?.textContent ?? e.id, b: e.getBoundingClientRect() }))
      .filter(({ b }) => b.width > 2 && b.height > 20 && b.height < 48);
    const out: string[] = [];
    all.forEach((x, i) =>
      all.slice(i + 1).forEach((y) => {
        const apart = x.b.right <= y.b.left + 1 || y.b.right <= x.b.left + 1;
        const center = Math.abs(x.b.top + x.b.height / 2 - y.b.top - y.b.height / 2);
        const height = Math.abs(x.b.height - y.b.height);
        if (!apart || center > 8) return;
        if (center > 0.75 || (height > 0.75 && height < 4)) out.push(`not level: ${x.name} ${x.b.top}/${x.b.height} and ${y.name} ${y.b.top}/${y.b.height}`);
      }),
    );
    return out;
  });
const TARGET_TYPES = [/^SSH/, /^REST/, /^Traefik/, /^Vault KV/, /^pfSense/, /^PiKVM/];

const SCREENS: Screen[] = [
  { name: 'certificates list', path: `${O}/certificates` },
  { name: 'certificate wizard', path: `${O}/certificates/new` },
  { name: 'certificate upload', path: `${O}/certificates/upload` },
  { name: 'certificate import', path: `${O}/certificates/import` },
  { name: 'clients', path: `${O}/clients` },
  { name: 'enroll client', path: `${O}/clients/new` },
  ...TARGET_TYPES.map((t) => ({
    name: `target ${t.source}`,
    path: `${O}/delivery/targets/new`,
    open: async (page: Page) => {
      await page.getByRole('combobox', { name: 'Type' }).click();
      await choose(page.getByRole('option', { name: t }));
    },
  })),
  { name: 'layout', path: `${O}/delivery/layouts/new` },
  { name: 'action sheet', path: `${O}/delivery/actions?edit=new` },
  { name: 'deploy credential sheet', path: `${O}/delivery/credentials`, open: press('Add credential') },
  { name: 'cas', path: `${O}/issuers/cas`, open: press(/^Add CA/) },
  { name: 'dns credentials', path: `${O}/issuers/dns` },
  { name: 'accounts', path: `${O}/issuers/accounts` },
  { name: 'alert events', path: `${O}/alerts/events` },
  { name: 'channel sheet', path: `${O}/alerts/channels?edit=new` },
  { name: 'monitors', path: `${O}/alerts/monitors` },
  { name: 'monitor form', path: `${O}/alerts/monitors/new` },
  { name: 'audit', path: `${O}/audit` },
  { name: 'flow', path: `${O}/flow` },
  { name: 'issuance defaults', path: '/settings/issuance-defaults' },
  { name: 'general settings', path: '/settings/general' },
  { name: 'authentication settings', path: '/settings/authentication' },
  { name: 'integrations', path: '/settings/integrations' },
  { name: 'backup settings', path: '/settings/backup' },
  { name: 'agent settings', path: '/settings/agents' },
  { name: 'role bindings', path: '/settings/access?tab=bindings' },
  { name: 'api keys', path: '/settings/access?tab=keys' },
];

const CONTROLS = 'input:not([type=file],[type=checkbox]),textarea,[role=combobox],[role=radio],[role=switch],button';

/** Tags every visible control in `el`'s row and remembers its box. */
async function measure(el: Locator) {
  await el.evaluate((node, sel) => {
    const visible = (b: DOMRect) => b.width > 0 && b.height > 0;
    const me = node.getBoundingClientRect();
    const scope = node.closest('[role=dialog]') ?? document.querySelector('main') ?? document.body;
    const row = Array.from(scope.querySelectorAll<HTMLElement>(sel)).filter((e) => {
      const b = e.getBoundingClientRect();
      return visible(b) && b.top < me.bottom && b.bottom > me.top;
    });
    (window as unknown as { __row: unknown }).__row = row.map((e) => {
      const b = e.getBoundingClientRect();
      return { e, self: e === node, x: b.x, w: b.width, h: b.height, dy: b.y - me.y };
    });
  }, CONTROLS);
}

/** What moved or resized since `measure`, among the controls still on the page. */
async function moved(page: Page): Promise<string[]> {
  await page.waitForTimeout(60);
  return page.evaluate(() => {
    type R = { e: HTMLElement; self: boolean; x: number; w: number; h: number; dy: number };
    const out: string[] = [];
    for (const r of (window as unknown as { __row: R[] }).__row) {
      if (!r.e.isConnected) continue;
      const b = r.e.getBoundingClientRect();
      if (b.width === 0) continue;
      const off = (a: number, c: number) => Math.abs(a - c) > 0.75;
      const name = r.e.getAttribute('aria-label') ?? r.e.textContent?.trim().slice(0, 30) ?? r.e.id;
      if (off(b.width, r.w) || off(b.height, r.h)) out.push(`${name}: ${r.w.toFixed(1)}x${r.h.toFixed(1)} -> ${b.width.toFixed(1)}x${b.height.toFixed(1)}`);
      else if (off(b.x, r.x)) out.push(`${name}: x ${r.x.toFixed(1)} -> ${b.x.toFixed(1)}`);
    }
    return out;
  });
}

async function sweep(page: Page): Promise<string[]> {
  const bad: string[] = [];
  // A combobox's popover is a dialog too, and lingers while it fades out.
  const dialog = page.locator('[role=dialog]:not([data-slot=popover-content])').last();
  const root = (await dialog.isVisible()) ? dialog : page.getByRole('main');
  const note = async (what: string) => {
    for (const m of await moved(page)) bad.push(`${what} => ${m}`);
  };

  const inputs = root.locator('input:not([type=file],[type=date],[type=checkbox],[readonly]):enabled,textarea:enabled');
  for (let i = 0; i < (await inputs.count()); i++) {
    const el = inputs.nth(i);
    if (!(await el.isVisible())) continue;
    const label = (await el.getAttribute('aria-label')) ?? (await el.getAttribute('id')) ?? `input ${i}`;
    await el.click();
    await measure(el);
    await el.evaluate((n) => ((window as unknown as { __el: Element }).__el = n));
    await page.keyboard.type((await el.getAttribute('type')) === 'number' ? '12' : 'ab', { delay: 5 });
    if (!(await page.evaluate(() => document.activeElement === (window as unknown as { __el: Element }).__el))) bad.push(`${label}: lost focus while typing`);
    await note(`type in ${label}`);
  }

  const radios = root.locator('[role=radio]:enabled');
  for (let i = 0; i < Math.min(await radios.count(), 30); i++) {
    const el = radios.nth(i);
    if (!(await el.isVisible())) continue;
    const label = (await el.textContent())?.trim() ?? '';
    await measure(el);
    await el.click();
    // Leaving an edited form asks first; the earlier typing was only a probe.
    const discard = page.getByRole('button', { name: 'Discard', exact: true });
    if (await discard.isVisible()) {
      await discard.click();
      continue;
    }
    await note(`select ${label}`);
  }

  const chips = root.locator('[role=group] button[aria-pressed]:enabled');
  for (let i = 0; i < Math.min(await chips.count(), 12); i++) {
    const el = chips.nth(i);
    if (!(await el.isVisible())) continue;
    const label = (await el.textContent())?.trim() ?? '';
    for (const verb of ['toggle', 'toggle back']) {
      await measure(el);
      await el.click();
      await note(`${verb} ${label}`);
    }
  }

  const combos = root.locator('[role=combobox]:enabled');
  for (let i = 0; i < (await combos.count()); i++) {
    const el = combos.nth(i);
    if (!(await el.isVisible())) continue;
    const label = (await el.getAttribute('aria-label')) ?? `combobox ${i}`;
    if (label === 'Type') continue; // each target type is its own screen
    for (let o = 0; o < 6; o++) {
      await expect(page.locator('[cmdk-list]')).toHaveCount(0);
      await measure(el);
      const before = (await el.boundingBox())!;
      const same = await el.elementHandle();
      await el.click();
      const opts = page.locator('[role=option]:not([aria-disabled=true])');
      await page.locator('[cmdk-list]').waitFor();
      if (o >= (await opts.count())) {
        await closeList(page);
        break;
      }
      await choose(opts.nth(o));
      await closeList(page);
      await note(`pick option ${o + 1} of ${label}`);
      // A rebuilt row leaves nothing to compare above, so look the control up again.
      if (!(await same!.evaluate((n) => n.isConnected)) && (await el.isVisible())) {
        const after = (await el.boundingBox())!;
        bad.push(`pick option ${o + 1} of ${label}: rebuilt${Math.abs(after.width - before.width) > 0.75 ? `, ${before.width} -> ${after.width} wide` : ''}`);
      }
    }
    const clear = root.getByRole('button', { name: `Clear ${label}`, exact: true });
    if (await clear.isVisible()) {
      await measure(el);
      await clear.click();
      await note(`clear ${label}`);
    }
  }
  return bad;
}

test.describe('controls keep their size, place and focus', () => {
  test.use({ actionTimeout: 3_000 });
  // One login for every screen: each sign-in revokes the previous session.
  let state: Awaited<ReturnType<import('@playwright/test').BrowserContext['storageState']>>;
  test.beforeAll(async ({ browser }) => {
    if (process.env.CF_E2E_STATE) {
      state = JSON.parse(readFileSync(process.env.CF_E2E_STATE, 'utf8')) as typeof state;
      return;
    }
    const page = await browser.newPage({ baseURL: E2E.baseURL });
    await page.goto('/login');
    await signInLocal(page);
    await expect(page).toHaveURL(new RegExp(`${O}/overview`));
    state = await page.context().storageState();
    await page.close();
  });

  for (const [size, viewport] of Object.entries({ desktop: { width: 1440, height: 900 }, mobile: { width: 375, height: 800 } })) {
    for (const [i, s] of SCREENS.entries()) {
      test(`${s.name} (${size})`, async ({ page }) => {
        page.on('dialog', (d) => void d.accept());
        await page.context().addCookies(state.cookies);
        await page.setViewportSize(viewport);
        await page.goto(s.path);
        await expect(page.getByRole('heading').first()).toBeVisible();
        await page.waitForLoadState('networkidle');
        // Themes share every size, so alternate them instead of doubling the run.
        await setTheme(page, i % 2 ? 'dark' : 'light');
        await s.open?.(page);
        await page.waitForTimeout(550); // sheet slide-in
        const uneven = await level(page);
        expect([...uneven, ...(await sweep(page))]).toEqual([]);
      });
    }
  }
});

test('a busy button keeps its width', async ({ page }) => {
  await page.goto('/login');
  const breakGlass = page.getByRole('button', { name: 'Break-glass login' });
  if (await breakGlass.isVisible()) await breakGlass.click();
  await page.getByLabel('Admin password').fill('wrong-password');
  await page.route('**/api/v1/auth/login', async (r) => {
    await new Promise((done) => setTimeout(done, 800));
    await r.continue();
  });
  const button = page.locator('form button[type=submit]');
  const before = await button.boundingBox();
  await button.click();
  await expect(button).toHaveAccessibleName(/Signing in/);
  expect((await button.boundingBox())?.width).toBeCloseTo(before!.width, 0);
});

// A closing list returns focus when its exit animation ends, which used to
// close a menu opened in the meantime.
test('a menu opened right after picking an option stays open', async ({ page }) => {
  await page.goto('/login');
  await signInLocal(page);
  await expect(page).toHaveURL(new RegExp(`${O}/overview`));
  await page.goto(`${O}/audit`);
  await page.getByRole('combobox', { name: 'Resource type' }).click();
  await choose(page.getByRole('option').first());
  await page.getByRole('button', { name: /^Account menu for/ }).click();
  await page.waitForTimeout(500);
  await expect(page.getByRole('radio', { name: 'Light' })).toBeVisible();
});
