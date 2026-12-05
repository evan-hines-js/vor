import { test, expect } from '@playwright/test';
import { createServer, createConnection } from 'node:net';
import { mkdir, writeFile, readFile, readdir, rename } from 'node:fs/promises';
import { join } from 'node:path';
import { clients } from './backend.mjs';
import { launch, createVault, goOnline, unlock, lock, join as joinVault, sync, syncUntil, treeKey, detail, saveCopy, addFile, newEntryIn, revealField, typeField, showVault, sharedPage, syncMs } from './ui.mjs';

// Every file under `root`, except those in `skip`, holding the first bytes of
// `content` or `name`.
async function holding(root, content, name, skip = []) {
  const found = [];
  for (const entry of await readdir(root, {recursive: true, withFileTypes: true})) {
    if (!entry.isFile()) continue;
    const path = join(entry.parentPath, entry.name);
    if (skip.includes(path)) continue;
    const bytes = await readFile(path).catch(() => Buffer.alloc(0));
    if (bytes.includes(content.subarray(0, 32)) || bytes.includes(Buffer.from(name))) found.push(path);
  }
  return found;
}

// Stands in front of every file port in the loopback registry, as the
// network between devices would: each service entry is rewritten to name a
// relay that forwards to the real port. An armed relay cuts its next stream
// after two complete fixed records and part of the next, so resumption must
// keep the verified prefix without reading partial bytes as a new record.
function fileNetwork(registry) {
  const sockets=new Set(), servers=[], relayPorts=new Set();
  const state={armed:false, dropped:0, blocked:false};
  const cutoff=2*65572+13;
  const track=socket=>{ sockets.add(socket); socket.once('close',()=>sockets.delete(socket)); };
  const relay=async port=>{
    const server=createServer(socket=>{
      track(socket);
      if(state.blocked) { socket.destroy(); return; }
      const interrupt=state.armed;
      state.armed=false;
      let forwarded=0;
      const upstream=createConnection({host:'127.0.0.1',port});
      track(upstream);
      socket.on('error',()=>upstream.destroy());
      upstream.on('error',()=>socket.destroy());
      socket.once('close',()=>upstream.destroy());
      socket.pipe(upstream);
      upstream.on('data',chunk=>{
        if(interrupt && forwarded+chunk.length>=cutoff) {
          const prefix=chunk.subarray(0,cutoff-forwarded);
          forwarded=cutoff; state.dropped++;
          upstream.pause(); upstream.destroy();
          socket.end(prefix);
          return;
        }
        forwarded+=chunk.length;
        socket.write(chunk);
      });
      upstream.on('end',()=>socket.end());
    });
    await new Promise((resolve,reject)=>{ server.once('error',reject); server.listen(0,'127.0.0.1',resolve); });
    servers.push(server);
    relayPorts.add(server.address().port);
    return server.address().port;
  };
  // An entry is three lines: sync port, file port or `-`, discovery.
  const intercept=async()=>{
    for(const name of await readdir(registry)) {
      if(name.endsWith('.partial') || name.endsWith('.relay')) continue;
      const path=join(registry,name);
      const text=await readFile(path,'utf8').catch(()=>null);
      const lines=text?.split('\n');
      if(!lines || lines.length<3 || lines[1]==='-' || relayPorts.has(Number(lines[1]))) continue;
      lines[1]=String(await relay(Number(lines[1])));
      // The service may have been withdrawn meanwhile; never revive its entry.
      if(await readFile(path,'utf8').catch(()=>null)!==text) continue;
      await writeFile(`${path}.relay`,lines.join('\n'));
      await rename(`${path}.relay`,path);
    }
  };
  let running=true;
  const loop=(async()=>{ while(running) { await intercept(); await new Promise(resolve=>setTimeout(resolve,20)); } })();
  return {
    state,
    async close() {
      running=false; await loop;
      for(const socket of sockets) socket.destroy();
      await Promise.all(servers.map(server=>new Promise(resolve=>server.close(resolve))));
    },
  };
}

test('shared file: join, receive owner bytes, resume while the owner is locked, and review a remote replacement', async ({browser}) => {
  test.setTimeout(180000);
  const run=await clients(browser,['shared-file-owner','shared-file-recipient']);
  const {homes,engines,contexts}=run;
  const network=fileNetwork(run.routes[0].registry);
  const key='Parcels/Little parcel';
  let ownerChoice=null, recipientChoice=null;
  const folders=homes.map((_, i)=>join(run.session, `chosen-${i}`));
  await Promise.all(folders.map(folder=>mkdir(folder)));
  try {
    const owner=await launch(contexts[0],engines[0],{pickFile:async command=>command==='choose_folder'?folders[0]:ownerChoice});
    const recipient=await launch(contexts[1],engines[1],{pickFile:async command=>command==='choose_folder'?folders[1]:recipientChoice});
    const source=join(homes[0],'original.bin');
    const bytes=Buffer.from(Array.from({length:196621},(_,i)=>(i*17)%256));
    await writeFile(source,bytes);
    const receiving=async()=>(await engines[1].invoke({kind:'list'})).shared[0].file_jobs.filter(job=>job.direction==='receiving');
    const stored=async name=>(await engines[1].invoke({kind:'list'})).shared[0].entries.find(row=>row.key===name)?.versions[0].files[0]?.here;
    await test.step('Owner stores a file before inviting anyone',async()=>{
      await createVault(owner,'owner password');
      await goOnline(owner);
      ownerChoice=source;
      await addFile(owner,key,source);
      await expect(owner.getByRole('status')).toHaveText(`saved ${key} ✧`,{timeout:15000});
      await expect(owner.locator('#file-hosting')).toHaveText('sharing your files.');
      expect(await holding(homes[0],bytes,'original.bin',[source])).toEqual([]);
    });
    await test.step('Owner saves a copy of their own file into the folder they choose',async()=>{
      await expect(detail(owner).getByRole('button',{name:'Download',exact:true})).toHaveCount(0);
      const saved=await saveCopy(owner);
      expect(saved).toBe(join(folders[0],'original.bin'));
      expect(await readFile(saved)).toEqual(bytes);
      await expect(owner.locator('#file-jobs')).toBeHidden();
      await expect(detail(owner).getByRole('button',{name:'Save a copy…',exact:true})).toBeVisible();
    });
    await test.step('Recipient joins and sees the file after pressing Sync',async()=>{
      network.state.armed=true;
      await joinVault(owner,recipient,'recipient password');
      await syncUntil(recipient, async () => {
        await expect(treeKey(recipient,key)).toHaveAttribute('aria-label','Little parcel, file',{timeout:1000});
      });
      await treeKey(recipient, key).locator('.row-open').click();
      await expect(detail(recipient).getByText('original.bin',{exact:true})).toBeVisible();
    });
    await test.step('Recipient keeps the same download through a dropped file connection, encrypted',async()=>{
      // Nothing downloads on its own: the recipient presses Download.
      await detail(recipient).getByRole('button',{name:'Download',exact:true}).click();
      await expect.poll(()=>stored(key),{timeout:30000}).toBe('private');
      expect(network.state.dropped).toBe(1);
      await expect.poll(receiving).toEqual([]);
      expect(await holding(homes[1],bytes,'original.bin')).toEqual([]);
      await expect(recipient.locator('#detail iframe, #detail img, #detail video, #detail object, #detail embed')).toHaveCount(0);
    });
    await test.step('A stored file saves a copy at once, without the network',async()=>{
      await lock(owner);
      await detail(recipient).getByRole('button',{name:'Open Downloads',exact:true}).click();
      await treeKey(recipient, 'Downloads/original.bin').locator('.row-open').click();
      const saved=await saveCopy(recipient);
      await showVault(recipient, 'shared');
      expect(saved).toBe(join(folders[1],'original.bin'));
      expect(await readFile(saved)).toEqual(bytes);
      expect(await holding(homes[1],bytes,'original.bin')).toEqual([]);
      expect(await holding(folders[1],bytes,'original.bin')).toEqual([saved]);
      await expect.poll(receiving).toEqual([]);
      await unlock(owner,'owner password');
      await goOnline(owner);
      await expect(owner.locator('#file-hosting')).toHaveText('sharing your files.', {timeout:10000});
    });
    await test.step('Locking the owner pauses a download; no replica exists; unlocking resumes it',async()=>{
      const second='Parcels/Second parcel', secondSource=join(homes[0],'second.bin');
      const secondBytes=Buffer.from(Array.from({length:70001},(_,i)=>(i*31)%256));
      await writeFile(secondSource,secondBytes);
      network.state.blocked=true;
      // Unlocking shows the private vault first; this file is shared.
      await showVault(owner, 'shared');
      ownerChoice=secondSource;
      await addFile(owner,second,secondSource);
      await expect(owner.getByRole('status')).toHaveText(`saved ${second} ✧`,{timeout:15000});
      await syncUntil(recipient, async () => {
        await expect(treeKey(recipient,second)).toBeVisible({timeout:1000});
      });
      await treeKey(recipient, second).locator('.row-open').click();
      await detail(recipient).getByRole('button',{name:'Download',exact:true}).click();
      // Every file connection is cut, so the kept request waits and asks again.
      await expect(recipient.locator('#file-jobs')).toContainText(`${second}: waiting for a device that holds this file to come online. i’ll keep asking...`,{timeout:15000});
      await lock(owner);
      network.state.blocked=false;
      expect(await stored(second)).toBe('absent');
      expect(await holding(homes[1],secondBytes,'second.bin')).toEqual([]);
      await unlock(owner,'owner password');
      await goOnline(owner);
      await expect(owner.locator('#file-hosting')).toHaveText('sharing your files.', {timeout:10000});
      await expect(recipient.getByRole('status')).toHaveText(`Saved to your private vault (Downloads): ${second}.`,{timeout:60000});
      expect(await stored(second)).toBe('private');
      expect(await holding(homes[1],secondBytes,'second.bin')).toEqual([]);
      expect(await holding(homes[0],secondBytes,'second.bin',[secondSource])).toEqual([]);
      await expect.poll(receiving).toEqual([]);
      await expect(recipient.locator('#file-jobs')).toBeHidden();
      await treeKey(recipient, second).locator('.row-open').click();
      await detail(recipient).getByRole('button',{name:'Open Downloads',exact:true}).click();
      await treeKey(recipient, 'Downloads/second.bin').locator('.row-open').click();
      expect(await readFile(await saveCopy(recipient))).toEqual(secondBytes);
      await showVault(recipient, 'shared');
      ownerChoice=source;
    });
    await test.step('A remote replacement holds a pending local edit until the saved versions are reviewed',async()=>{
      // Syncs arrive under the open draft on their own, from Sync automatically.
      await sharedPage(owner);
      await owner.getByRole('switch',{name:'Sync automatically',exact:true}).check();
      await showVault(owner, 'shared');
      await treeKey(owner, key).locator('.row-open').click();
      await detail(owner).getByRole('button',{name:'Edit',exact:true}).click();
      const ownerForm=owner.locator('#detail form.editor');
      await expect(ownerForm.getByLabel('Attached files',{exact:true})).toContainText('original.bin');
      const remoteSource=join(homes[1],'replacement.bin');
      await writeFile(remoteSource,'a different saved file');
      recipientChoice=remoteSource;
      await treeKey(recipient, key).locator('.row-open').click();
      await detail(recipient).getByRole('button',{name:'Edit',exact:true}).click();
      const recipientForm=recipient.locator('#detail form.editor');
      await recipientForm.getByRole('button',{name:'Remove original.bin',exact:true}).click();
      await recipientForm.getByRole('button',{name:'+ Add field',exact:true}).click();
      await recipientForm.getByRole('button',{name:'Attach a file',exact:true}).click();
      await recipientForm.getByRole('button',{name:'Save',exact:true}).click();
      await expect(detail(recipient).getByText('replacement.bin',{exact:true})).toBeVisible({timeout:15000});
      await expect(ownerForm.getByText('This entry changed while you were editing. Your draft is only on this device.',{exact:true})).toBeVisible({timeout:2 * syncMs()});
      await expect(ownerForm.getByRole('button',{name:'Save',exact:true})).toBeDisabled();
      const before=(await engines[0].invoke({kind:'list'})).shared[0].entries.find(row=>row.key===key);
      expect(before.versions).toHaveLength(1);
      expect(before.versions[0].files[0].name).toBe('replacement.bin');
      await ownerForm.getByRole('button',{name:'Review saved changes',exact:true}).click();
      await ownerForm.getByRole('button',{name:'Save',exact:true}).click();
      await expect(detail(owner).getByText('original.bin',{exact:true})).toBeVisible({timeout:15000});
      const after=(await engines[0].invoke({kind:'list'})).shared[0].entries.find(row=>row.key===key);
      expect(after.versions).toHaveLength(1);
      expect(after.versions[0].revision).not.toBe(before.versions[0].revision);
      await syncUntil(recipient, async () => {
        const row=(await engines[1].invoke({kind:'list'})).shared[0].entries.find(row=>row.key===key);
        expect(row.versions.map(version=>version.revision)).toEqual([after.versions[0].revision]);
      });
    });
    if(process.env.PWDEBUG==='1') await recipient.pause();
  } finally {
    await network.close();
    await run.close();
  }
});

// A login is just fields plus attachments: transferring its attachment must
// retain the entry's other fields and keep the received bytes in private.
test('real clients: a login attachment downloads into the receiving private vault', async ({browser}) => {
  test.setTimeout(180000);
  const run = await clients(browser, ['login-file-owner', 'login-file-member']);
  const [ownerEngine, memberEngine] = run.engines;
  const source = join(run.homes[0], 'recovery.txt');
  const output = join(run.session, 'chosen');
  const bytes = Buffer.from('recovery attachment marker 7dce: keep these bytes');
  await writeFile(source, bytes);
  await mkdir(output);
  try {
    const owner = await launch(run.contexts[0], ownerEngine, {pickFile: async () => source});
    const member = await launch(run.contexts[1], memberEngine, {pickFile: async () => output});
    await createVault(owner, 'owner password');
    await goOnline(owner);
    const editor = await newEntryIn(owner, 'Login', 'Login');
    await editor.getByLabel('Title', {exact: true}).fill('Login');
    await typeField(editor, 'Username', 'member name');
    await typeField(editor, 'Password', 'login secret');
    await editor.getByRole('button', {name: '+ Add field', exact: true}).click();
    await editor.getByRole('button', {name: 'Attach a file', exact: true}).click();
    await expect(editor.getByLabel('Attached files', {exact: true})).toContainText('recovery.txt');
    await editor.getByRole('button', {name: 'Save', exact: true}).click();
    await expect(detail(owner).getByText('recovery.txt', {exact: true})).toBeVisible({timeout: 15000});
    await joinVault(owner, member, 'member password');
    await syncUntil(member, async () => {
      await expect(treeKey(member, 'Login')).toBeVisible({timeout: 1000});
    });
    await treeKey(member, 'Login').locator('.row-open').click();
    expect(await revealField(member, 'Login', 'password')).toBe('login secret');
    await detail(member).getByRole('button', {name: 'Download', exact: true}).click();
    await expect.poll(async () => {
      const listing = await memberEngine.invoke({kind: 'list'});
      return listing.shared[0].entries.find(row => row.key === 'Login')?.versions[0].files[0]?.here;
    }, {timeout: 30000}).toBe('private');
    // Once received, bytes can be recovered even with the owner locked.
    await lock(owner);
    await detail(member).getByRole('button', {name: 'Open Downloads', exact: true}).click();
    await treeKey(member, 'Downloads/recovery.txt').locator('.row-open').click();
    const saved = await saveCopy(member);
    expect(await readFile(saved)).toEqual(bytes);
    const listing = await memberEngine.invoke({kind: 'list'});
    const login = listing.shared[0].entries.find(row => row.key === 'Login');
    const username = await memberEngine.invoke({kind: 'reveal', vault: {shared: 0},
      revision: login.versions[0].revision, field: 'username'});
    expect(username.value).toBe('member name');
  } finally {
    await run.close();
  }
});
