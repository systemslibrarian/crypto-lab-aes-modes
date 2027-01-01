import { createCipheriv } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { assertThisLab } from './identity';
import { HINTS } from '../src/attack-challenge/hints';

async function enter(page: Page): Promise<void> {
  // A fragment-only navigation can retain an earlier editor and disclosure.
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
  await page.locator('input[name="student-language"][value="javascript"]').check();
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
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 });
}

test('Challenge fragment and keyboard navigation select exactly its eleventh tab', async ({ page }) => {
  await enter(page);
  // The strip numbers each cell; the number is aria-hidden, so the tab's name is still the title alone.
  await expect(page.locator('#tab-challenge')).toHaveText('11 Challenge');
  await expect(page.locator('#tab-challenge')).toHaveAccessibleName('Challenge');
  await expect(page.locator('[role="tab"]').last()).toHaveId('tab-challenge');
  await expect(page.locator('[role="tabpanel"]')).toHaveCount(11);
  await expect(page.locator('[role="tabpanel"]:not([hidden])')).toHaveCount(1);
  expect(await page.locator('#student-code').inputValue()).toContain('starter guesses');
  await page.locator('#tab-challenge').press('Home');
  await expect(page.locator('#panel-ecb')).toBeVisible();
  await page.locator('#tab-ecb').press('End');
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#tab-challenge')).toBeFocused();
  expect(new URL(page.url()).hash).toBe('#challenge');
  await page.goto('#tab-cbc');
  await expect(page.locator('#panel-cbc')).toBeVisible();
  await page.goto('#attack-challenge');
  await expect(page.locator('#challenge')).toBeVisible();
  expect(new URL(page.url()).hash).toBe('#challenge');
  await page.goto('#student-adversary');
  await expect(page.locator('#challenge')).toBeVisible();
  expect(new URL(page.url()).hash).toBe('#challenge');
});

test('Challenge defaults to Python and exposes the standard identity and kit', async ({ page }) => {
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  await expect(page.locator('#challenge .challenge-title-row h2')).toHaveText('Challenge');
  await expect(page.locator('#challenge .challenge-kind')).toHaveText('Distinguish');
  await expect(page.locator('#challenge .challenge-level')).toHaveText('Intermediate');
  await expect(page.locator('input[name="student-language"][value="python"]')).toBeChecked();
  await expect(page.locator('#student-code')).toHaveValue(/def adversary\(oracle\) -> int:/);
  await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'aes-modes-python-kit.zip');
  await expect(page.locator('.challenge-callout a')).toHaveAttribute('href', '#challenge');
  await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.29.1');
  await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
  expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
    nodes.map((node) => (node as HTMLElement).dataset.challengePart),
  )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
  expect(await page.locator('#student-python-reference').evaluate((reference) =>
    reference.nextElementSibling?.classList.contains('student-editor'),
  )).toBe(true);
  expect(await page.locator('.student-editor').evaluate((editor) =>
    editor.firstElementChild?.id,
  )).toBe('student-language');
});

test('Python oracle bridge runs the known repeated-block solution against the real browser AES game', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  await schedule(page, [1]);
  await page.locator('#student-worked > summary').click();
  await page.locator('#student-load-worked').click();
  await expect(page.locator('#student-code')).toHaveValue(/ciphertext = oracle\.encrypt\(bytes\(32\)\)/);
  await batch(page, 10);
  await expect(page.locator('#student-wins')).toHaveText('10');
  await expect(page.locator('#student-advantage')).toHaveAttribute('data-value', '1');
  await expect(page.locator('#student-trace')).toContainText('Query 1');
});

test('result lifecycle preserves no-op events, retires real edits, and gives deliberate reruns fresh identifiers', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
  await batch(page, 10);
  const first = await page.locator('#student-state').getAttribute('data-run-id');
  const estimate = await page.locator('#student-estimate').innerText();
  for (const id of ['student-code', 'student-trials', 'student-prediction']) {
    await page.locator(`#${id}`).dispatchEvent('input');
  }
  await page.locator('#student-exercise').dispatchEvent('change');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
  await expect(page.locator('#student-estimate')).toHaveText(estimate, { useInnerText: true });

  await page.locator('#student-trials').fill('11');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
  await expect(page.locator('#student-state')).toContainText('Run again');
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  const second = await page.locator('#student-state').getAttribute('data-run-id');
  expect(second).not.toBe(first);
  await page.locator('#student-run').dispatchEvent('click');
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 });
  await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', second!);
  await expect(page.locator('#student-batches-attempted')).toHaveText('2');
});

test('FAIL-CLOSED: Python exceptions and wrong return types report their actual cause', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  for (const [source, message] of [
    ['def adversary(oracle) -> int:\n    raise ValueError("student test failure")\n', 'ValueError: student test failure'],
    ['def adversary(oracle) -> int:\n    return "real"\n', 'must return the number 0 or 1'],
  ]) {
    await page.locator('#student-code').fill(source!);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(message!);
    await expect(page.locator('#student-state')).not.toContainText('time limit');
    await expect(page.locator('#student-errors')).toHaveText('1');
    await expect(page.locator('#student-completed')).toHaveText('0');
  }
});

test('FAIL-CLOSED: Python timeout terminates the worker and a later run recovers', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    while True:\n        pass\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
  await expect(page.locator('#student-state')).toContainText(/exceeded its \d+ ms time limit/);
  await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  await expect(page.locator('#student-completed')).toHaveText('1');
});

test('FAIL-CLOSED: Python runtime-load failure explains the kit fallback and retries cleanly', async ({ page }) => {
  test.setTimeout(180_000);
  const runtime = '**/pyodide/pyodide.asm.wasm';
  await page.route(runtime, (route) => route.abort());
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
  await expect(page.locator('#student-state')).toContainText(/Python could not be loaded|Python could not start/);
  await expect(page.locator('#student-python-fallback')).toBeVisible();
  await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'aes-modes-python-kit.zip');
  await page.unroute(runtime);
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
});

test('FAIL-CLOSED: oversized share code names the size limit and does not create a link', async ({ page }) => {
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  await page.locator('#student-code').fill(`# ${'x'.repeat(9_000)}\ndef adversary(oracle) -> int:\n    return 0\n`);
  await page.locator('#student-share').click();
  await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  await expect(page.locator('#student-share-status')).toContainText('limit is 8,000');
  await expect(page.locator('#student-share-link')).toHaveValue('');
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

test('a Share my solution link opens the Challenge tab with the shared program', async ({ page }) => {
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  const source = 'def adversary(oracle) -> int:\n    return 1  # shared program\n';
  await page.locator('#student-code').fill(source);
  await page.locator('#student-share').click();
  const link = await page.locator('#student-share-link').inputValue();
  expect(new URL(link).hash).toMatch(/^#share=/);
  await page.goto('about:blank');
  await assertThisLab(page, link);
  await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
  await expect(page.locator('#panel-ecb')).toBeHidden();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#student-code')).toHaveValue(source);
  await expect(page.locator('#student-share-status')).toContainText('Loaded a shared program');
  await expect(page.locator('#challenge .challenge-title-row')).toBeInViewport();
  expect(new URL(page.url()).hash).toMatch(/^#share=/);
});

test('FAIL-CLOSED: a Python program cannot catch a refused query and still score, as in the kit', async ({ page }) => {
  test.setTimeout(240_000);
  await page.goto('about:blank');
  await assertThisLab(page, './#challenge');
  const caught = (body: string): string => `def adversary(oracle) -> int:\n    try:\n${body}    except Exception:\n        pass\n    return 1\n`;
  for (const [source, message] of [
    [caught('        oracle.encrypt(b"x")\n'), 'Send 16–128 bytes, in multiples of 16. This game does not add padding.'],
    [caught('        for _ in range(9):\n            oracle.encrypt(bytes(16))\n'), 'This game permits at most 8 oracle queries.'],
    [caught('        oracle.encrypt("0" * 16)\n'), 'oracle.encrypt expects bytes (in JavaScript: an array or Uint8Array).'],
  ]) {
    await page.locator('#student-code').fill(source!);
    await page.locator('#student-step').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(message!);
    await expect(page.locator('#student-completed')).toHaveText('0');
    await expect(page.locator('#student-errors')).toHaveText('1');
  }
  // The kit accepts these two as well: a list of byte values, and True for 1.
  await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    oracle.encrypt([0] * 32)\n    return True\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  await expect(page.locator('#student-trial')).toContainText('The program returned 1');
});

test('every exercise has its own three hints, opened one at a time above the solution', async ({ page }) => {
  await page.goto('./#challenge');
  const exercise = page.locator('#student-exercise');
  await expect(exercise).toBeVisible();
  const items = page.locator('#student-hint-list > li');
  const next = page.locator('#student-hint-next');
  const ids = await exercise.locator('option').evaluateAll((all) => all.map((option) => (option as HTMLOptionElement).value));
  expect([...ids].sort()).toEqual(Object.keys(HINTS).sort());
  for (const [id, hints] of Object.entries(HINTS)) {
    await exercise.selectOption(id);
    await expect(items).toHaveCount(0);
    for (const [index, text] of [hints.look, hints.idea, hints.outline].entries()) {
      await next.click();
      await expect(items).toHaveCount(index + 1);
      await expect(items.last().locator('p')).toHaveText(text);
    }
    await expect(next).toBeHidden();
  }
  expect(await page.locator('#student-hints').evaluate((hints) => hints.nextElementSibling?.id)).toBe('student-worked');
});
