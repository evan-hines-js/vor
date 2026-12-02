// What the UI-only specs read from the Rust source instead of copying it:
// constants, request kinds and the messages the app refuses with. Anything
// missing fails loudly, so a Rust change cannot leave a stale copy here.
import {readFileSync, readdirSync} from 'node:fs';
import {join, resolve} from 'node:path';

export const rustSource = file => readFileSync(resolve(file), 'utf8');

// The first capture of `pattern` in `file`.
export function rustMatch(file, pattern) {
  const found = pattern.exec(rustSource(file));
  if (!found) throw new Error(`${pattern} is not in ${file}`);
  return found[1];
}
export const rustNumber = (file, pattern) => Number(rustMatch(file, pattern));

// The string literals of Rust code, past its comments and char literals.
function literals(code) {
  const found = [];
  for (let at = 0; at < code.length;) {
    const rest = code.slice(at, at + 3);
    if (rest.startsWith('//')) { const end = code.indexOf('\n', at); at = end < 0 ? code.length : end; continue; }
    if (rest.startsWith('/*')) { const end = code.indexOf('*/', at + 2); at = end < 0 ? code.length : end + 2; continue; }
    const raw = /^r(#*)"/.exec(code.slice(at, at + 8));
    if (raw && !/[A-Za-z0-9_]/.test(code[at - 1] ?? '')) {
      const close = `"${raw[1]}`, start = at + raw[0].length, end = code.indexOf(close, start);
      found.push(code.slice(start, end)); at = end + close.length; continue;
    }
    if (code[at] === '"') {
      let end = at + 1;
      while (end < code.length && code[end] !== '"') end += code[end] === '\\' ? 2 : 1;
      found.push(unescape(code.slice(at + 1, end))); at = end + 1; continue;
    }
    const char = /^'(?:\\u\{[0-9a-fA-F]+\}|\\.|[^'\\\n])'/.exec(code.slice(at, at + 12));
    at += char ? char[0].length : 1;
  }
  return found;
}
export const rustStrings = (file, pattern) => literals(rustMatch(file, pattern));

function unescape(body) {
  return body
    .replace(/\\\n\s*/g, '')
    .replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/\\(["\\'nt0])/g, (_, c) => ({n: '\n', t: '\t', 0: '\0'})[c] ?? c);
}

// Follow the app's untagged request groups to their kind-tagged leaves.
// Group names and command names both come from Rust, so adding a domain cannot
// silently remove its commands from the UI contract check.
export function requestKinds() {
  const source = rustSource('crates/vor-app/src/lib.rs');
  const visited = new Set();
  function kinds(name) {
    if (visited.has(name)) throw new Error(`Repeated request group ${name}`);
    visited.add(name);
    const declaration = `pub enum ${name} {`, start = source.indexOf(declaration);
    if (start < 0) throw new Error(`${declaration} is not in crates/vor-app/src/lib.rs`);
    const body = source.slice(start, source.indexOf('\n}', start));
    const untagged = source.includes(`#[serde(untagged)]\n${declaration}`);
    return [...body.matchAll(/^ {4}([A-Z][A-Za-z0-9]*)(?:\((?:Box<)?([A-Z][A-Za-z0-9]*)>?\))?/gm)]
      .flatMap(([, variant, child]) => {
        if (!untagged) return [variant.replace(/(?<!^)([A-Z])/g, '_$1').toLowerCase()];
        if (!child) throw new Error(`Request group ${name}::${variant} has no enum payload`);
        return kinds(child);
      });
  }
  return kinds('Request');
}

function sources(dir, found = []) {
  for (const entry of readdirSync(dir, {withFileTypes: true})) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) { if (entry.name !== 'tests') sources(path, found); }
    else if (entry.name.endsWith('.rs')) found.push(path);
  }
  return found;
}

// Every message text the Rust crates spell, each `{…}` placeholder a hole.
let messages;
function rustMessages() {
  if (messages) return messages;
  const crates = resolve('crates');
  const texts = readdirSync(crates).flatMap(name => {
    const src = join(crates, name, 'src');
    try { return sources(src); } catch { return []; }
  }).flatMap(path => literals(readFileSync(path, 'utf8')));
  const escape = text => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // A template whose fixed text is this short would match nearly anything.
  messages = texts.map(text => text.split(/\{[^{}]*\}/))
    .filter(parts => parts.join('').length >= 8)
    .map(parts => new RegExp(`^${parts.map(escape).join('.+?')}$`, 's'));
  return messages;
}

// Whether `text` is one of the messages the Rust crates refuse with.
export const isRustMessage = text => rustMessages().some(message => message.test(text));
