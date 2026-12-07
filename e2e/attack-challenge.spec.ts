import { createCipheriv } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { assertThisLab } from './identity';

async function enter(page: Page): Promise<void> {
  // A fragment-only navigation can retain an earlier editor and disclosure.
  await page.goto('about:blank');
  await assertThisLab(page, './#attack-challenge');
  await expect(page.locator('#attack-challenge')).toBeVisible();
  await expect(page.locator('#tab-attack-challenge')).toHaveAttribute('aria-selected', 'true');
}

async function schedule(page: Page, bits: readonly number[], key = Array.from({ length: 16 }, (_, i) => i)): Promise<void> {
  // A host-only deterministic test fixture. Worker entropy is separate. Tokens
  // retain ordinary entropy; the 16-byte draw immediately after a bit is its key.
  await page.evaluate(({ bits, key }) => {
    const original = crypto.getRandomValues.bind(crypto);
    let game = 0, nextKey = false;
    crypto.getRandomValues = ((array: Uint8Array<ArrayBuffer>) => {
      original(array);
      if (array instanceof Uint8Array && array.length === 1) { array[0] = bits[game++ % bits.length]; nextKey = true; }
      else if (array instanceof Uint8Array && array.length === 16 && nextKey) { array.set(key); nextKey = false; }
      else if (array instanceof Uint8Array && array.length === 32) {
        array.fill(3, 0, 16); array.fill(9, 16);
      }
      return array;
    }) as typeof crypto.getRandomValues;
  }, { bits, key });
}

async function batch(page: Page, count = 10): Promise<void> {
  await page.locator('#student-trials').fill(String(count));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
}

test('Attack Challenge fragment and keyboard navigation select exactly its tenth tab', async ({ page }) => {
  await enter(page);
  await expect(page.locator('[role="tabpanel"]')).toHaveCount(10);
  await expect(page.locator('[role="tabpanel"]:not([hidden])')).toHaveCount(1);
  expect(await page.locator('#student-code').inputValue()).toContain('starter guesses');
  await page.locator('#tab-attack-challenge').press('Home');
  await expect(page.locator('#panel-ecb')).toBeVisible();
  await page.locator('#tab-ecb').press('End');
  await expect(page.locator('#attack-challenge')).toBeVisible();
  await expect(page.locator('#tab-attack-challenge')).toBeFocused();
  expect(new URL(page.url()).hash).toBe('#attack-challenge');
  await page.goto('#tab-cbc');
  await expect(page.locator('#panel-cbc')).toBeVisible();
  await page.goto('#attack-challenge');
  await expect(page.locator('#attack-challenge')).toBeVisible();
});

test('actual browser challenger uses the existing block wrapper without padding and matches independent AES', async ({ page }) => {
  await enter(page);
  const key = Uint8Array.from({ length: 16 }, (_, i) => i);
  await schedule(page, [1], Array.from(key));
  const block = Uint8Array.from('00112233445566778899aabbccddeeff'.match(/../g)!, byte => parseInt(byte, 16));
  const message = new Uint8Array([...block, ...block]);
  await page.locator('#student-code').fill(`async function attack(oracle) { await oracle.encrypt(${JSON.stringify(Array.from(message))}); return 1; }`);
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step');
  const cipher = createCipheriv('aes-128-ecb', key, null); cipher.setAutoPadding(false);
  const expected = Buffer.concat([cipher.update(message), cipher.final()]).toString('hex');
  const displayed = await page.locator('#student-trace .student-query code').nth(1).textContent();
  expect(displayed!.replace(/\s/g, '')).toBe(expected);
  expect(expected).toBe('69c4e0d86a7b0430d8cdb78070b4c55a'.repeat(2));
  await expect(page.locator('#student-trial')).toContainText('hidden bit was 1');
  await expect(page.locator('#student-completed')).toHaveText('1');
  await expect(page.locator('#student-success')).toHaveText('—');
});

test('worked and inverted adversaries give independently known outcomes in both worlds', async ({ page }) => {
  for (const bit of [0, 1]) {
    await enter(page); await schedule(page, [bit]);
    await page.locator('#student-worked > summary').click();
    await expect(page.locator('#student-reference-values')).toContainText('1 − 2⁻¹²⁹');
    await expect(page.locator('#student-reference-values')).toContainText('1 − 2⁻¹²⁸');
    await page.locator('#student-load-worked').click();
    await batch(page);
    await expect(page.locator('#student-wins')).toHaveText('10');
    await expect(page.locator('#student-advantage')).toHaveAttribute('data-value', '1');
    const good = await page.locator('#student-code').inputValue();
    const inverse = good.replace('return equal ? 1 : 0;', 'return equal ? 0 : 1;');
    expect(inverse).not.toBe(good);
    await page.locator('#student-code').fill(inverse);
    await batch(page);
    await expect(page.locator('#student-wins')).toHaveText('0');
    await expect(page.locator('#student-advantage')).toHaveAttribute('data-value', '-1');
    await expect(page.locator('#student-trial')).toContainText('GUESS DID NOT MATCH');
  }
});

test('constant guesses retain per-world denominators session history and current JSON', async ({ page }) => {
  await enter(page); await schedule(page, [0, 1]);
  const source = 'async function attack() { return 1; }';
  await page.locator('#student-code').fill(source);
  await batch(page, 20);
  for (const bit of [0, 1]) {
    await expect(page.locator(`#student-bit${bit}-total`)).toHaveText('10');
    await expect(page.locator(`#student-bit${bit}-guess1`)).toHaveText('10');
  }
  await expect(page.locator('#student-wins')).toHaveText('10');
  await expect(page.locator('#student-conditional-gap')).toHaveAttribute('data-value', '0');
  await batch(page, 10);
  await expect(page.locator('#student-batches-attempted')).toHaveText('2');
  await expect(page.locator('#student-batch-warning')).toContainText('Selecting');
  const download = page.waitForEvent('download');
  await page.locator('#student-export').click();
  const file = await download;
  expect(file.suggestedFilename()).toBe('aes-ecb-attack-experiment.json');
  const stream = await file.createReadStream(); const chunks = [];
  for await (const chunk of stream!) chunks.push(chunk);
  const record = JSON.parse(Buffer.concat(chunks).toString());
  expect(record.code).toBe(source);
  expect(record.counts).toMatchObject({ completed: 10, wins: 5, errors: 0 });
  expect(record.batchesWithSameCode.completed).toBe(2);
  await page.locator('#student-code').fill(source + '\n');
  await expect(page.locator('#student-export')).toBeDisabled();
  await expect(page.locator('#student-batches-attempted')).toHaveText('0');
  await page.locator('#student-code').fill(source);
  await expect(page.locator('#student-batches-attempted')).toHaveText('2');
});

test('invalid queries guesses and caught query-limit errors invalidate an AES batch', async ({ page }) => {
  await enter(page); await schedule(page, [1]);
  for (const source of [
    'async function attack(oracle) { await oracle.encrypt([0]); return 1; }',
    'async function attack(oracle) { try { await oracle.encrypt(Array(16).fill(256)); } catch (_) {} return 1; }',
    'async function attack(oracle) { try { for (let i=0;i<9;i++) await oracle.encrypt(new Uint8Array(16)); } catch (_) {} return 1; }',
    'async function attack() { return 2; }',
  ]) {
    await page.locator('#student-code').fill(source);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
    await expect(page.locator('#student-errors')).toHaveText('1');
    await expect(page.locator('#student-completed')).toHaveText('0');
    await expect(page.locator('#student-success')).toHaveText('—');
    await expect(page.locator('#student-interval')).not.toHaveAttribute('data-low');
  }
});

test('AES response-dependent abstention cannot report the selected twenty wins as a batch', async ({ page }) => {
  await enter(page); await schedule(page, [...Array(20).fill(0), 1]);
  await page.locator('#student-code').fill(`async function attack(oracle) {
    const c = await oracle.encrypt(new Uint8Array(32));
    if (c.slice(0,16).every((byte,i) => byte === c[i+16])) throw new Error('I abstain');
    return 0;
  }`);
  await page.locator('#student-trials').fill('1000');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
  await expect(page.locator('#student-attempted')).toHaveText('21');
  await expect(page.locator('#student-completed')).toHaveText('20');
  await expect(page.locator('#student-wins')).toHaveText('20');
  await expect(page.locator('#student-errors')).toHaveText('1');
  await expect(page.locator('#student-success')).toHaveText('—');
  await expect(page.locator('#student-interval')).not.toHaveAttribute('data-low');
  await expect(page.locator('#student-batches-failed')).toHaveText('1');
  await expect(page.locator('#student-export')).toBeDisabled();
});
