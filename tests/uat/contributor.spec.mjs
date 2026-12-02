import {test, expect} from '@playwright/test';
import {contractEngine} from './contract-engine.mjs';
import {launch, createVault, treeKey, fields, detail} from './ui.mjs';

test('contributors can change their own entries but only review mixed-author conflicts', async ({context}) => {
  const engine = contractEngine({role: 'contributor'});
  const page = await launch(context, engine);
  await createVault(page, 'pw');
  await engine.invoke({kind: 'set_value', vault: {shared: 0}, key: 'My login', expected: [],
    value: fields({username: 'me', password: 'mine'})});
  await treeKey(page, 'My login').locator('.row-open').click();
  await expect(detail(page).getByRole('button', {name: 'Edit', exact: true})).toBeVisible();
  await expect(detail(page).getByRole('button', {name: 'Delete…', exact: true})).toBeVisible();
  engine.afterRemoval({shared: 0}, 'My login', fields({username: 'another member', password: 'theirs'}));
  await expect(detail(page).getByText(/versions saved separately/)).toBeVisible();
  await expect(detail(page).getByRole('button', {name: 'Keep this version', exact: true})).toHaveCount(0);
  await expect(detail(page).getByRole('button', {name: 'Delete…', exact: true})).toBeHidden();
  await expect(page.getByRole('button', {name: 'New entry', exact: true})).toBeVisible();
  expect(engine.violations).toEqual([]);
});
