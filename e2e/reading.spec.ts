import { expect, test } from '@playwright/test';
import { assertThisLab } from './identity';

const dois = [
  '10.6028/nist.fips.197-upd1',
  '10.6028/nist.sp.800-38a',
  '10.1007/s00145-008-9026-x',
  '10.6028/nist.sp.800-38d',
  '10.6028/nist.sp.800-38c',
  '10.1109/SFCS.1997.646128',
];

test('Further reading is initially visible outside main with pinned links in order', async ({ page }) => {
  await assertThisLab(page, './');
  const reading = page.locator('#lecture-reading');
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

  await page.locator('#tab-challenge').click();
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(reading).toBeVisible();
});
