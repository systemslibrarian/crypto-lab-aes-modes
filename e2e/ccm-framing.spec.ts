import { expect, test } from '@playwright/test';

test('CCM shows complete counter blocks and preserves the entered plaintext', async ({ page }) => {
  await page.goto('.');
  await page.locator('#tab-ccm').click();
  for (const value of ['', '\uFEFF  Café 🔐  ', '12345678901234567']) {
    await page.locator('#ccm-plaintext').fill(value);
    await page.locator('#ccm-encrypt-btn').click();
    const nonce = (await page.locator('#ccm-nonce').innerText()).replace(/\s/g, '').toLowerCase();
    expect(nonce).toHaveLength(26);
    const payloadBytes = Buffer.byteLength(value, 'utf8');
    const wire = (await page.locator('#ccm-ciphertext').innerText()).replace(/\s/g, '');
    expect(wire.length).toBe((payloadBytes + 16) * 2);
    const rows = (await page.locator('#ccm-math-rows').innerText()).replace(/\s/g, '').toLowerCase();
    for (let n = 0; n <= Math.ceil(payloadBytes / 16); n++) {
      expect(rows).toContain('01' + nonce + n.toString(16).padStart(4, '0'));
    }
    await page.locator('#ccm-decrypt-correct-btn').click();
    expect(await page.locator('#ccm-decrypt-output code').textContent()).toBe(value);
    if (value === '') await expect(page.locator('#ccm-decrypt-output')).toContainText('Empty plaintext (0 bytes)');
  }
});
