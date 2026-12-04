import { createWriteStream } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { spawn } from 'node:child_process';
import { basename, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';

// `network: 'held'` keeps every unlocked session connecting until `connect()`.
// `securityKey` names the software security key plugged in for the run.
export function backend(home, topology, {network, securityKey, session = topology?.registry} = {}) {
  const child = spawn(process.env.VOR_UAT_BIN ?? resolve('target/debug/vor-uat'), [], { env: { ...process.env, XDG_RUNTIME_DIR: session ?? process.env.XDG_RUNTIME_DIR, VOR_UAT_HOME: home, VOR_UAT_TRANSPORT: topology ? JSON.stringify({...topology, network: network ?? 'ready'}) : undefined, VOR_UAT_SECURITY_KEY: securityKey }, stdio: ['pipe', 'pipe', 'pipe'] });
  // Diagnostics are always drained so a full pipe never stalls the engine;
  // `VOR_UAT_LOG_DIR` keeps them, one file per test home.
  if (process.env.VOR_UAT_LOG_DIR) child.stderr.pipe(createWriteStream(join(process.env.VOR_UAT_LOG_DIR, `${basename(home)}.log`), {flags: 'a'}));
  else child.stderr.resume();
  const pending = [];
  let failure;
  createInterface({ input: child.stdout }).on('line', line => {
    const next = pending.shift();
    if (!next) return;
    const reply = JSON.parse(line);
    if (reply.status === 'success') next.resolve(reply.value); else next.reject(new Error(reply.error));
  });
  child.on('error', error => { failure = error; for (const next of pending.splice(0)) next.reject(error); });
  child.on('exit', code => {
    failure = new Error(`Vault API exited (${code})`);
    for (const next of pending.splice(0)) next.reject(failure);
  });
  // One frame to vor-uat: an app request, a command of the desktop's page,
  // or what the person does at Vor's secure window.
  const send = frame => {
    if (failure) return Promise.reject(failure);
    return new Promise((resolve, reject) => {
      pending.push({resolve, reject}); child.stdin.write(JSON.stringify(frame)+'\n');
    });
  };
  return {
    connect() { return send('connect'); },
    invoke(request) { return send({request}); },
    page(command) { return send({page: command}); },
    person(action) { return send({person: action}); },
    async stop() {
      if (child.exitCode !== null || failure) return;
      const exited = new Promise(resolve => child.once('exit', resolve));
      child.stdin.end(); await exited;
    },
  };
}


// Every backend of one test shares a loopback registry: each hosted service
// appears there under its address, as a published descriptor would.
export async function topology(count, directory = tmpdir()) {
  const registry = await mkdtemp(join(directory, 'vor-loopback-'));
  return Array.from({length: count}, () => ({registry}));
}

// The real clients of one test, one per name: each a home in a fresh folder,
// its own backend and browser context, and with two or more clients one
// loopback registry they share. `options` go to every backend; `restart(i,
// options)` replaces client `i`'s backend on the same home and route.
// `close()` ends every context and backend and removes the homes and the
// registry, so no spec leaves a home behind.
export async function clients(browser, names, options = {}) {
  const homes = await Promise.all(names.map(name => mkdtemp(join(tmpdir(), `vor-${name}-`))));
  // The confined clients share one private session directory for loopback
  // registrations and the files their pickers exchange.
  const session = await mkdtemp(join(tmpdir(), 'vor-session-'));
  const routes = names.length > 1 ? await topology(names.length, session) : [undefined];
  const engines = homes.map((home, i) => backend(home, routes[i], {...options, session}));
  const contexts = await Promise.all(homes.map(() => browser.newContext()));
  return {
    homes, routes, engines, contexts, session,
    async restart(i, restarted = {}) {
      await engines[i].stop();
      engines[i] = backend(homes[i], routes[i], {...restarted, session});
      return engines[i];
    },
    async close() {
      // A timed-out test may already have lost its browser. Still wait for
      // every context and release all backends/homes before reporting that error.
      const closed = await Promise.allSettled(contexts.map(context => context.close()));
      await Promise.all(engines.map(engine => engine.stop()));
      await Promise.all(homes.map(home => rm(home, {recursive: true, force: true})));
      await rm(session, {recursive: true, force: true});
      const errors = closed.filter(result => result.status === 'rejected').map(result => result.reason);
      if (errors.length) throw new AggregateError(errors, 'Could not close every browser context');
    },
  };
}
