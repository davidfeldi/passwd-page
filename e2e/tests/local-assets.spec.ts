import { test, expect } from './fixture';

test('embedded pages hydrate using only local assets and authorized scripts', async ({ page, baseURL }) => {
  let external = 0;
  let violations = 0;
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin === baseURL || url.protocol === 'data:') return route.continue();
    external++;
    return route.abort();
  });
  page.on('console', message => {
    if (/content security policy/i.test(message.text())) violations++;
  });

  await page.goto('/');
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  await expect(page.locator('script[type="application/ld+json"]')).toHaveCount(1);
  await page.goto('/share');
  await page.locator('#secret-input').fill('local fixture');
  await page.getByRole('button', { name: 'Create Secret Link' }).press('Enter');
  await expect(page.locator('.qr-svg svg')).toBeVisible();
  const link = await page.locator('#result-url').inputValue();
  await page.setViewportSize({ width: 375, height: 810 });
  await page.goto(link);
  await page.getByRole('button', { name: 'Reveal Secret' }).press('Enter');
  await expect(page.locator('.secret-text')).toHaveText('local fixture');
  expect(external).toBe(0);
  expect(violations).toBe(0);
});
