import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('ordinary CBC, CTR and GCM preserve exactly empty and BOM-prefixed input', async ({ page }) => {
  await page.goto('.');
  const message = '\uFEFFLibrary';
  for (const mode of ['cbc', 'ctr', 'gcm']) {
    await page.locator(`#tab-${mode}`).click();
    const input = page.locator(`#${mode}-plaintext`);
    const ciphertext = page.locator(`#${mode}-ciphertext`);
    const result = page.locator(`#${mode}-decrypt-output .decrypt-result.decrypt-ok`);

    await input.fill('');
    await page.locator(`#${mode}-encrypt-btn`).click();
    await page.locator(`#${mode}-decrypt-correct-btn`).click();
    await expect(result).toBeVisible();
    expect(await result.textContent()).toBe('');
    if (mode === 'cbc') await expect(ciphertext).toHaveText(/^[a-f0-9]{32}$/u);
    else await expect(ciphertext).toBeEmpty();

    await input.fill(message);
    await page.locator(`#${mode}-encrypt-btn`).click();
    await page.locator(`#${mode}-decrypt-correct-btn`).click();
    await expect(result).toBeVisible();
    expect(await result.textContent()).toBe(message);
  }
});

test('skip link reaches main before tab navigation takes focus', async ({ page, browserName }) => {
  await page.goto('.');
  expect(await page.evaluate(() => document.activeElement?.tagName)).toBe('BODY');
  await expect(page.locator('#tab-ecb')).toHaveAttribute('aria-selected', 'true');
  // WebKit follows Safari's macOS link-navigation convention: Option+Tab
  // includes links, while plain Tab moves directly to form controls.
  await page.keyboard.press(browserName === 'webkit' ? 'Alt+Tab' : 'Tab');
  await expect(page.locator('.cl-skip-link')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#main-content')).toBeFocused();

  await page.locator('#tab-ecb').focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.locator('#tab-cbc')).toBeFocused();
  await expect(page.locator('#tab-cbc')).toHaveAttribute('aria-selected', 'true');
  const scan = await new AxeBuilder({ page }).include('[role="tablist"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('ordinary ECB preserves intentionally empty and BOM-prefixed input', async ({ page }) => {
  await page.goto('.');
  const input = page.locator('#ecb-plaintext');
  const ciphertext = page.locator('#ecb-ciphertext');
  const result = page.locator('#ecb-decrypt-output .decrypt-result.decrypt-ok');

  await expect(input).toHaveValue('YELLOW SUBMARINEYELLOW SUBMARINE');
  for (const message of ['', '\uFEFFLibrary']) {
    await input.fill(message);
    await page.getByRole('button', { name: 'Encrypt with ECB mode' }).click();
    await expect(ciphertext).toHaveText(/^[a-f0-9]{32}$/u);
    await page.getByRole('button', { name: 'Decrypt (correct key)', exact: true }).click();
    await expect(result).toBeVisible();
    expect(await result.textContent()).toBe(message);
  }
});
