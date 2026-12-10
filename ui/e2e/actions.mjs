// Pressing an object's action by its key: an object window shows one button and a More menu (A-5250), a list its
// Actions menu. Both are found here, so a tour part says what it presses, not where it lives.
export async function pressAction(scope, name) {
  const page = scope.page();
  await scope.locator('[data-testid="action-strip"], [data-testid="list-actions"]').first().waitFor({ state: 'visible', timeout: 10000 });
  const direct = scope.locator(`[data-testid="action"][data-action="${name}"]`);
  if (await direct.count()) {
    await direct.first().click();
    return;
  }
  const more = scope.locator('[data-testid="action-more"], [data-testid="list-actions"]');
  if (!(await more.count())) throw new Error(`action ${name}: not offered (no button and no menu)`);
  await more.first().click();
  await page.locator(`.fw-amenu [data-testid="action"][data-action="${name}"]`).first().click();
}
