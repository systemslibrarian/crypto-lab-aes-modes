import { expect, type Page } from '@playwright/test';

/** Real controls only; reused by the full desktop and narrow accessibility walk. */
export async function driveAttackChallenge(page: Page, scan: (label: string) => Promise<void>): Promise<void> {
  await page.locator('#tab-challenge').click();
  await expect(page.locator('#challenge')).toBeVisible();
  await scan('Challenge — initial Python editor and contract');
  await page.locator('#student-python-reference > summary').click();
  await scan('Challenge — Python quick reference open');
  await page.locator('#student-share').click();
  await scan('Challenge — Python share link shown');
  await page.locator('#student-code').fill(`# ${'x'.repeat(9_000)}\ndef adversary(oracle) -> int:\n    return 0\n`);
  await page.locator('#student-share').click();
  await scan('Challenge — oversized Python share refused');
  await page.locator('#student-reset').click();
  await page.locator('#student-worked > summary').click();
  await page.locator('#student-load-worked').click();
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 });
  await scan('Challenge — Python oracle bridge result');
  await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return "real"\n');
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
  await scan('Challenge — Python return-type error');
  await page.locator('#student-reset').click();
  await page.locator('input[name="student-language"][value="javascript"]').check();
  await scan('Challenge — retained JavaScript editor and contract');
  await page.locator('#student-code').focus();
  await scan('Challenge — keyboard editor focus');
  if (!await page.locator('#student-worked').evaluate((element) => (element as HTMLDetailsElement).open)) {
    await page.locator('#student-worked > summary').click();
  }
  await page.locator('.student-classroom > summary').click();
  await scan('Challenge — public worked answer and classroom prompts');
  await page.locator('#student-load-worked').click();
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step');
  await scan('Challenge — committed guess and transcript');
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await scan('Challenge — completed batch ledger and interval');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-batches-completed')).toHaveText('2');
  await scan('Challenge — repeated batch selection note');
  await page.locator('#student-code').fill('async function attack(oracle) { await oracle.encrypt([0]); return 0; }');
  await scan('Challenge — edited result retired');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
  await scan('Challenge — failed input and incomplete batch');
  await page.locator('#student-code').fill('async function attack() { while (true) {} }');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-attempted')).toHaveText('1');
  await page.locator('#student-stop').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'stopped');
  await scan('Challenge — stopped batch with interrupted game');
  await page.locator('#student-reset').click();
  await page.locator('#student-trials').fill('0');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toContainText('INPUT REFUSED');
  await scan('Challenge — refused batch size');
}
