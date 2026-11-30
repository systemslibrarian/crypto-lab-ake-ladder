import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [320, 1280]) {
  test(`honest exchange evidence stays accessible at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto('./');
    await page.locator('#honest-run').press('Enter');
    const summary = page.locator('#honest-out-evidence summary');
    await expect(summary).toBeVisible();
    await summary.press('Enter');
    await expect(summary).toBeFocused();
    await expect(page.locator('#honest-out-evidence pre')).toBeVisible();
    const result = await new AxeBuilder({ page })
      .include('section[aria-labelledby="honest"]')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(result.violations).toEqual([]);
  });
}
