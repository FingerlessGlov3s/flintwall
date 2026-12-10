// The theme choice lives in Preferences (user menu), nowhere else: a tour part that needs a theme opens Preferences,
// picks it there, and closes the window again if it opened it.
export async function pickTheme(page, name) {
  let opened = false;
  if ((await page.getByTestId('theme').count()) === 0) {
    await page.getByTestId('user-menu').click();
    await page.locator('.ant-dropdown').getByRole('menuitem', { name: 'Preferences' }).click();
    await page.getByTestId('theme').first().waitFor({ state: 'visible', timeout: 10000 });
    opened = true;
  }
  await page.getByTestId('theme').getByText(name, { exact: true }).click();
  if (opened) await page.evaluate(() => window.__fw.wm.get().filter((w) => w.kind === 'prefs').forEach((w) => window.__fw.wm.close(w.id)));
  await page.waitForTimeout(250);
}
