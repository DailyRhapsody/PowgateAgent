/**
 * Tamper-evident audit log: append-only JSONL with a SHA-256 hash chain.
 * Zero dependencies; works in Node (FileAuditLog) and in memory/tests
 * (MemoryAuditLog). Every entry includes `seq`, `ts`, `type`, `prev`, `hash`.
 */

import { sha256Hex } from './sha256.js';

export const GENESIS_HASH = '0'.repeat(64);

/** Deterministic JSON: object keys sorted recursively, undefined dropped. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value === undefined ? null : value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  }
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

export function computeEntryHash(entry) {
  const { hash: _ignored, ...body } = entry;
  return sha256Hex(canonicalJson(body));
}

/**
 * Verify a hash-chained audit log (array of entries, or JSONL string).
 * Returns { ok, count, badAt, reason } — badAt is the 1-based seq of the first bad entry.
 */
export function verifyAuditLog(input) {
  let entries = input;
  if (typeof input === 'string') {
    entries = [];
    const lines = input.split('\n');
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line) continue;
      try {
        entries.push(JSON.parse(line));
      } catch {
        return { ok: false, count: entries.length, badAt: entries.length + 1, reason: `line ${i + 1} is not valid JSON` };
      }
    }
  }
  if (!Array.isArray(entries)) return { ok: false, count: 0, badAt: 1, reason: 'audit log is not an array' };
  let prev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const where = i + 1;
    if (!e || typeof e !== 'object') return { ok: false, count: entries.length, badAt: where, reason: 'entry is not an object' };
    if (e.seq !== where) return { ok: false, count: entries.length, badAt: where, reason: `seq mismatch (expected ${where}, got ${e.seq})` };
    if (e.prev !== prev) return { ok: false, count: entries.length, badAt: where, reason: 'prev hash mismatch' };
    const expected = computeEntryHash(e);
    if (e.hash !== expected) return { ok: false, count: entries.length, badAt: where, reason: 'entry hash mismatch (content was modified)' };
    prev = e.hash;
  }
  return { ok: true, count: entries.length, badAt: null, reason: null };
}

export class MemoryAuditLog {
  constructor(entries = []) {
    this.entries = [];
    this.prev = GENESIS_HASH;
    for (const e of entries) this.#push(e);
  }

  #push(event) {
    const body = { ...event, ts: event.ts ?? Date.now() };
    const entry = { seq: this.entries.length + 1, ...body, prev: this.prev };
    entry.hash = computeEntryHash(entry);
    this.prev = entry.hash;
    this.entries.push(entry);
    return entry;
  }

  append(event) { return this.#push(event); }

  verify() { return verifyAuditLog(this.entries); }
}

export class FileAuditLog {
  constructor(path, { fsModule } = {}) {
    this.path = path;
    this.fs = fsModule || null; // injected in tests; resolved lazily for Node
    this._prev = null;
    this._count = 0;
  }

  get fsImpl() {
    if (!this.fs) {
      throw new Error('FileAuditLog requires Node.js fs (use MemoryAuditLog in non-Node runtimes)');
    }
    return this.fs;
  }

  _load() {
    if (this._prev !== null) return;
    const fs = this.fsImpl;
    let text = '';
    try { text = fs.readFileSync(this.path, 'utf8'); } catch { /* new file */ }
    const lines = text.split('\n').filter((l) => l.trim());
    if (!lines.length) {
      this._prev = GENESIS_HASH;
      this._count = 0;
      return;
    }
    let last = null;
    for (const line of lines) {
      try { last = JSON.parse(line); } catch { throw new Error(`audit log ${this.path} contains invalid JSON`); }
    }
    const check = verifyAuditLog(text);
    if (!check.ok) throw new Error(`audit log ${this.path} failed verification at entry ${check.badAt}: ${check.reason}`);
    this._prev = last.hash;
    this._count = lines.length;
  }

  append(event) {
    this._load();
    const fs = this.fsImpl;
    const body = { ...event, ts: event.ts ?? Date.now() };
    const entry = { seq: this._count + 1, ...body, prev: this._prev };
    entry.hash = computeEntryHash(entry);
    const dir = this.path.split('/').slice(0, -1).join('/');
    if (dir) { try { fs.mkdirSync(dir, { recursive: true }); } catch { /* ignore */ } }
    fs.appendFileSync(this.path, JSON.stringify(entry) + '\n');
    this._prev = entry.hash;
    this._count += 1;
    return entry;
  }

  readAll() {
    const fs = this.fsImpl;
    const text = fs.readFileSync(this.path, 'utf8');
    return text.split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l));
  }

  verify() {
    const fs = this.fsImpl;
    let text = '';
    try { text = fs.readFileSync(this.path, 'utf8'); } catch { return { ok: true, count: 0, badAt: null, reason: null }; }
    return verifyAuditLog(text);
  }
}

/** Node helper: create a FileAuditLog using the real fs, with a friendly error elsewhere. */
export async function openFileAuditLog(path) {
  let fs;
  try { fs = await import('node:fs'); } catch { throw new Error('FileAuditLog is only available in Node.js'); }
  return new FileAuditLog(path, { fsModule: fs });
}
