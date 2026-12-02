import { test, expect } from '@playwright/test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { backend } from './backend.mjs';
import { launch, createHome } from './ui.mjs';

for(const failInitial of [false, true]) test(`startup preserves ready-form input (initial failure: ${failInitial})`, async ({context}) => {
  const home = await mkdtemp(join(tmpdir(), 'vor-startup-'));
  const engine = backend(home);
  let release, first=true;
  const gate = new Promise(resolve => { release=resolve; });
  try {
    // The page's commands wait until the app is ready; the first may fail.
    const page = await launch(context, {
      invoke: request => engine.invoke(request),
      person: action => engine.person(action),
      page: async command => {
        if(first) { first=false; if(failInitial) throw new Error('Temporary startup failure'); }
        await gate;
        return engine.page(command);
      },
    });
    await expect(page.getByRole('button', {name:'Make my vault', exact:true})).toBeHidden();
    release();
    await createHome(page, 'ready little vault');
  } finally {
    release();
    await engine.stop();
    await rm(home, {recursive:true, force:true});
  }
});
