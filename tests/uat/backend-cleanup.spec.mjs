import { test, expect } from '@playwright/test';
import { access, rm } from 'node:fs/promises';
import { clients } from './backend.mjs';

test('a failed context close still stops every backend and removes test homes', async () => {
  const closed = [];
  let count = 0;
  const browser = {async newContext() {
    const id = count++;
    return {async close() {
      closed.push(id);
      if (id === 0) throw new Error('context already gone');
    }};
  }};
  const run = await clients(browser, ['cleanup-first', 'cleanup-second']);
  try {
    await Promise.all(run.engines.map(engine => engine.invoke({kind: 'list'})));
    await expect(run.close()).rejects.toThrow();
    expect(closed.sort()).toEqual([0, 1]);
    for (const engine of run.engines) {
      await expect(engine.invoke({kind: 'list'})).rejects.toThrow('Vault API exited');
    }
    for (const path of [...run.homes, run.routes[0].registry]) {
      await expect(access(path)).rejects.toThrow();
    }
  } finally {
    // Preserve cleanup even while this regression is red.
    await Promise.all(run.engines.map(engine => engine.stop()));
    await Promise.all([...run.homes, run.routes[0].registry].map(path => rm(path, {recursive: true, force: true})));
  }
});
