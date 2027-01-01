import { expect, test } from '@playwright/test';
import { assertThisLab } from './identity';

const dois = [
  '10.6028/nist.fips.197-upd1',
  '10.6028/nist.sp.800-38a',
  '10.1007/s00145-008-9026-x',
  '10.1007/978-3-540-30556-9_27',
  '10.6028/nist.sp.800-38d',
  '10.1016/j.ipl.2010.04.011',
  '10.6028/nist.sp.800-38c',
  '10.1145/3133956.3134027',
  '10.1007/3-540-46035-7_35',
  '10.1109/sp.2013.42',
  '10.1109/SFCS.1997.646128',
];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await assertThisLab(page, './');
  const reading = page.locator('#further-reading');
  await expect(reading).toBeVisible();
  await expect(reading.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await reading.evaluate((element) => element.closest('main') === null)).toBe(true);
  const links = reading.locator('a[href^="https://doi.org/"]');
  await expect(links).toHaveCount(dois.length);
  for (let index = 0; index < dois.length; index += 1) {
    await expect(links.nth(index)).toHaveText(`doi:${dois[index]}`);
    await expect(links.nth(index)).toHaveAttribute('href', `https://doi.org/${dois[index]}`);
  }
  await expect(reading.locator('a', { hasText: 'Official source (no DOI)' })).toHaveCount(2);
  // The secondary explanation moved here from the "Why This Matters" box; it is the last entry.
  await expect(reading.locator('a').last()).toHaveText('AES and SHA-2, the other half of encryption');
  await expect(reading.locator('a').last()).toHaveAttribute('href', 'https://ceoeconomy.com/article/aes-sha-symmetric-encryption-hashing-explained-quantum-grover');
  // The page ends with Further reading, Related demos and the verse, in this order.
  await expect(page.locator('main ~ *')).toHaveCount(3);
  await expect(page.locator('main + #further-reading + nav.related-demos + footer.scripture-footer')).toBeVisible();
  await expect(page.locator('.related-demos a')).toHaveText(['Padding Oracle', 'Shadow Vault', 'Ascon', 'Iron Letter', 'Iron Serpent']);

  await page.locator('#tab-challenge').click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(reading).toBeVisible();
});
