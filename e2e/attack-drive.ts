import { expect, type Page } from '@playwright/test';

/** Real controls only; reused by the full desktop and narrow accessibility walk. */
export async function driveAttackChallenge(page: Page, scan: (label: string) => Promise<void>): Promise<void> {
  await page.locator('#tab-attack-challenge').click();
  await expect(page.locator('#attack-challenge')).toBeVisible();
  await scan('Attack Challenge — initial editor and contract');
  await page.locator('#student-code').focus();
  await scan('Attack Challenge — keyboard editor focus');
  await page.locator('#student-worked > summary').click();
  await page.locator('.student-classroom > summary').click();
  await scan('Attack Challenge — public worked answer and classroom prompts');
  await page.locator('#student-load-worked').click();
  await page.locator('#student-step').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step');
  await scan('Attack Challenge — committed guess and transcript');
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
  await scan('Attack Challenge — completed batch ledger and interval');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-batches-completed')).toHaveText('2');
  await scan('Attack Challenge — repeated batch selection note');
  await page.locator('#student-code').fill('async function attack(oracle) { await oracle.encrypt([0]); return 0; }');
  await scan('Attack Challenge — edited result retired');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error');
  await scan('Attack Challenge — failed input and incomplete batch');
  await page.locator('#student-code').fill('async function attack() { while (true) {} }');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-attempted')).toHaveText('1');
  await page.locator('#student-stop').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'stopped');
  await scan('Attack Challenge — stopped batch with interrupted game');
  await page.locator('#student-reset').click();
  await page.locator('#student-trials').fill('0');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toContainText('INPUT REFUSED');
  await scan('Attack Challenge — refused batch size');
}
