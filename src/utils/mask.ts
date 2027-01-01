// The one place that keeps a credential out of what mcp-scan prints or writes.
// Findings and the connection block both quote the config, so the finished
// report is masked as a whole instead of each scanner remembering to.
// Every scan here is a single pass: a megabyte argument must not stall it.
import type { ResolvedServer } from '../types/config.js';
import type { ScanReport, ServerScanResult } from '../types/scan-result.js';
import { SECRET_PATTERNS } from '../data/secret-patterns.js';
import { launchWords } from './launch-wrappers.js';
import { unknownWords } from './unknown-words.js';
import { PEM_HEADER, entropyBits, isReference, isSecretName, keyValuePassword, looksSecret, namedValue } from './secret-values.js';
import crypto from 'crypto';

const MASK = '[redacted]';
const SHORTEST = 4;
const PLAIN = new Set(['true', 'false', 'null', 'none', 'auto', 'undefined', 'bearer', 'basic', 'token', 'apikey']);
const SCHEME = /^(bearer|basic|token|apikey)$/i;
// Formats that name a container around the secret; the userinfo rule below cuts those finer.
const FORMATS = SECRET_PATTERNS.filter(p => !p.keyContext && p.name !== 'Private Key' && p.name !== 'Database URL with Credentials')
  .map(p => new RegExp(p.regex.source, 'g'));
const TAIL = /[A-Za-z0-9_+/=-]/;

// Provider formats, private keys and anything written into a URL.
function formats(text: string): string[] {
  const out: string[] = [];
  for (const regex of FORMATS) {
    regex.lastIndex = 0;
    for (let m = regex.exec(text); m; m = regex.exec(text)) {
      // A key longer than the published format is still masked whole. The
      // search goes on behind it, so no character is walked twice.
      let end = m.index + m[0].length;
      while (end < text.length && TAIL.test(text[end])) end++;
      out.push(text.slice(m.index, end));
      regex.lastIndex = end;
    }
  }
  const pem = PEM_HEADER.exec(text);
  if (pem) out.push(text.slice(pem.index));
  for (const m of text.matchAll(/LS0tLS1CRUdJTi[A-Za-z0-9+/]+={0,2}/g)) out.push(m[0]);
  // Passwords are often written unescaped: "#", "/", "'" and "@" belong to them,
  // so everything up to the last "@" goes. Hiding too much of an address is fine.
  for (const m of text.matchAll(/:\/\/([^\s"]+)/g)) {
    const at = m[1].lastIndexOf('@');
    if (at < 0 || m[1].startsWith('[')) continue;
    const host = m[1].split(/[/?#]/, 1)[0];
    const colon = m[1].indexOf(':');
    if (colon < 0 || colon > at) {
      if (host.includes('@') && host.lastIndexOf('@') >= 8) out.push(host.slice(0, host.lastIndexOf('@')));
      continue;
    }
    // "://host:8080/a@b" holds a port and "://host/a:b@c" a path, not a password.
    if (!host.includes('@') && (colon >= host.length || /^\d{1,5}[/?#]/.test(m[1].slice(colon + 1)))) continue;
    out.push(m[1].slice(colon + 1, at));
  }
  for (const m of text.matchAll(/\b(?:Bearer|Basic)\s+([A-Za-z0-9+/._~-]{8,}={0,2})/g)) out.push(m[1]);
  return out;
}

const named = (key: string) => key.length <= 100 && isSecretName(key.replace(/^[^A-Za-z-]+/, ''));

const words = (text: string) => text.split(/[\s"'`,;&|<>()]+/).filter(Boolean);
// In prose "--api-key before starting" names no value.
const valueLike = (v: string) => v.length >= 8 && (/\d/.test(v) || looksSecret(v));

// "Name: value", alone or glued to its flag as in -HName:v and --header=Name:v.
const HEADER_WORD = /^(?:--?[A-Za-z][\w-]{0,60}=|-[A-Za-z])?([A-Za-z][\w-]{0,100}):(?!\/\/)([\s\S]*)$/;
const HEADER_TEXT = /^(?:--?[A-Za-z][\w-]{0,60}=|-[A-Za-z])?([A-Za-z][\w-]{0,100}):(?!\/\/)\s*(?:[A-Za-z][\w-]{0,20}\s+)?([\s\S]+)$/;

// The same inside a shell line: everything up to the closing quote, or to the
// end when none closes, so that no stretch of text is read twice.
const HEADER_QUOTED = /(["'])(?:--?[A-Za-z][\w-]{0,60}=|-[A-Za-z])?([A-Za-z][\w-]{0,100}):(?!\/\/)\s{0,20}(?:[A-Za-z][\w-]{0,20}\s{1,20})?((?:(?!\1)[^\\]|\\[\s\S])+)(?:\1|\\?$)/g;

// NAME = "v w", as written. It starts at a word's first letter only, so that
// one long word is read once.
const ASSIGNED_QUOTED = /(?<![\w.-])([A-Za-z_][\w.-]{0,100})\s{0,20}=\s{0,20}(["'])((?:(?!\2)[^\\]|\\[\s\S])+)(?:\2|\\?$)/g;

// Values filed under a secret's name: --flag v, NAME=v, "Header: v", ?key=v.
function namedValues(words: string[], prose = false): string[] {
  const out: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const parts = words[i].split(/[=]/);
    // The first secret name takes the rest of the word, later ones included.
    const at = parts.findIndex((part, p) => p + 1 < parts.length && named(part.slice(-200).split(/[?&;#]/).pop()!.replace(/%5f/gi, '_').replace(/%2d/gi, '-')));
    if (at >= 0) out.push(parts.slice(at + 1).join('='));
    // "Authorization: Bot v": any one word may name the scheme, so both go.
    const header = HEADER_WORD.exec(words[i]);
    if (header && named(header[1])) {
      const after = [...(header[2] ? [header[2]] : []), ...words.slice(i + 1, i + 3)];
      const value = after.slice(0, /^[A-Za-z]{1,12}$/.test(after[0] ?? '') ? 2 : 1);
      for (const v of value) {
        if (v.startsWith('-') || v.includes('://')) break;
        if (!SCHEME.test(v) && (!prose || valueLike(v))) out.push(v);
      }
      continue;
    }
    const flag = words[i].startsWith('-') && !words[i].includes('=') && named(words[i]);
    if (!flag) continue;
    const next = SCHEME.test(words[i + 1] ?? '') ? i + 2 : i + 1;
    if (words[next] !== undefined && !words[next].startsWith('-') && (!prose || valueLike(words[next]))) out.push(words[next]);
  }
  return out;
}

// Only a bare stand-in word or a reference is left readable: a real key can
// happen to contain "test123" or "example".
const worthMasking = (v: string) => v.length >= SHORTEST && !PLAIN.has(v.toLowerCase())
  && !/^(password|passwd|secret|changeme)$/i.test(v) && !isReference(v) && !/^(\.{0,2}|~)\/[A-Za-z._/-]*$/.test(v);

// Fields mcp-scan adds itself, and the words a JSON schema files under any name.
const OURS = new Set(['toolName', 'configPath']);
const TYPES = /^(string|number|integer|boolean|object|array)$/;

// Every string in an entry, known field or not, with the key it stands under.
// Keys are texts too. A list, so no depth of nesting can overflow the stack.
function leaves(entry: object): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  const seen = new Set<object>();
  const todo: Array<[string, unknown]> = Object.entries(entry).filter(([k]) => !OURS.has(k));
  while (todo.length > 0) {
    const [key, value] = todo.pop()!;
    if (typeof value === 'string' || typeof value === 'number') out.push([key, String(value)]);
    else if (value && typeof value === 'object' && !seen.has(value)) {
      seen.add(value);
      for (const [k, v] of Object.entries(value)) {
        if (!Array.isArray(value)) out.push(['', k]);
        todo.push([Array.isArray(value) ? key : k, v]);
      }
    }
  }
  return out;
}

const argsOf = (server: ResolvedServer) => (Array.isArray(server.args) ? server.args : Object.values(server.args ?? {}))
  .filter((a): a is string => typeof a === 'string');

/** Every word of a config entry that is not known to be safe. Keys name settings and are not values. */
export function wordsIn(server: ResolvedServer): string[] {
  const command = typeof server.command === 'string' ? server.command : undefined;
  const args = argsOf(server);
  // Only the server's own name stays readable; a nested "name" (env.name,
  // schema.tools[].name) is an ordinary value and must be judged like one.
  const values = leaves(server).filter(([key, value]) => key !== '' && !(key === 'name' && value === server.name)).map(([, value]) => value);
  return unknownWords([...values, ...launchWords(command, args)], command, args);
}

/** Every credential a config entry holds, wherever it stands. */
export function secretsIn(server: ResolvedServer): string[] {
  const args = argsOf(server);
  const pairs = [...Object.entries(server.env ?? {}), ...Object.entries(server.headers ?? {})]
    .filter((e): e is [string, string] => typeof e[1] === 'string');
  const texts = [server.name, server.type, server.command, server.url, ...args, ...pairs.flat()]
    .filter((t): t is string => typeof t === 'string');
  const all = leaves(server);
  const every = [...new Set(all.map(([, value]) => value))];
  const joinedWords = texts.flatMap(words);

  const found = [...every.flatMap(formats), ...namedValues(joinedWords)];
  // Whole values as the shell reads them, spaces included.
  const launch = launchWords(typeof server.command === 'string' ? server.command : undefined, args);
  launch.forEach((word, i) => {
    const pair = namedValue(word);
    if (pair && named(pair.key)) found.push(pair.value);
    else if (i > 0 && !word.startsWith('-') && launch[i - 1].startsWith('-') && named(launch[i - 1])) found.push(word);
  });
  for (const text of every) {
    for (const m of text.matchAll(ASSIGNED_QUOTED)) if (named(m[1])) found.push(m[3], m[3].replace(/\\(.)/g, '$1'));
    // One by one: a call cannot take the half million values a hostile text holds.
    for (const v of namedValues(words(text), true)) found.push(v);
    const password = keyValuePassword(text);
    if (password) found.push(password);
  }
  for (const [key, value] of all) if (named(key) && !TYPES.test(value)) found.push(value);
  // A whole argument or value under a secret's name, spaces and all.
  args.forEach((a, i) => { if (i > 0 && args[i - 1].startsWith('-') && named(args[i - 1])) found.push(a); });
  // "--flag=v" keeps its whole value, and so does a field of a JSON argument.
  for (const text of every) {
    const joined = /^(-{0,2}[A-Za-z][\w.-]{0,100})=([\s\S]+)$/.exec(text);
    if (joined && named(joined[1])) found.push(joined[2]);
    // A whole "Header: scheme v, w" keeps everything behind the first word.
    const header = HEADER_TEXT.exec(text);
    if (header && named(header[1])) found.push(header[2]);
    for (const m of text.matchAll(HEADER_QUOTED)) if (named(m[2])) found.push(m[3], m[3].replace(/\\(.)/g, '$1'));
    for (const m of text.matchAll(/"([^"\\]{1,100})"\s{0,20}:\s{0,20}"((?:[^"\\]|\\.)*)"/g)) {
      if (!named(m[1])) continue;
      found.push(m[2]);
      try {
        found.push(JSON.stringify(JSON.parse(`"${m[2].replace(/[\x00-\x1f]/g, '')}"`)).slice(1, -1));
      } catch (_e) { /* a broken escape: the value as written is already on the list */ }
    }
  }
  // A whole command line in "command" does not say where its secret ends: take the rest.
  const line = typeof server.command === 'string' ? server.command : '';
  for (const m of line.matchAll(/(?<!\S)(--?[A-Za-z][\w-]{0,60})(?:[ \t]{1,20}|=)/g)) {
    if (named(m[1])) { found.push(line.slice(m.index + m[0].length).trim()); break; }
  }
  // A server's name stays readable, so a random key pasted into it is taken here.
  for (const word of words(server.name ?? '')) if (word.length >= 20 && entropyBits(word) > 4.5) found.push(word);
  return [...new Set(found.map(v => v.replace(/^["']|["']$/g, '')).filter(worthMasking))];
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// A short word is hidden where it stands alone, or "data" would blank "database".
const alone = (word: string) => (word.length < 8 && /^[A-Za-z0-9]+$/.test(word) ? `(?<![A-Za-z0-9])${word}(?![A-Za-z0-9])` : escape(word));

// Longest first, so a secret that contains a shorter one goes whole.
function replacer(secrets: string[], partial: string[] = []): (text: string) => string {
  const forms = new Set<string>();
  for (const s of secrets) {
    forms.add(s);
    forms.add(JSON.stringify(s).slice(1, -1));
    try { forms.add(encodeURIComponent(s)); forms.add(decodeURIComponent(s)); } catch (_e) { /* not percent-encoded */ }
  }
  const all = [...forms].filter(s => s.length >= SHORTEST).sort((a, b) => b.length - a.length);
  const known = new Set(all);
  const loose = [...new Set(partial)].filter(w => w.length >= SHORTEST && !known.has(w)).sort((a, b) => b.length - a.length);
  const huge = [...all, ...loose].filter(s => s.length > 2000);
  const small = all.filter(s => s.length <= 2000);
  // Case-insensitive: some checks lowercase names and hosts before quoting them.
  // Each on its own, so that two overlapping secrets are both hidden in full;
  // a hostile config with very many goes through one combined search.
  // The combined one looks ahead from every position, so overlaps are seen too.
  const sources = [...small.map(escape), ...loose.filter(w => w.length <= 2000).map(alone)];
  const combined = sources.join('|');
  // A combined pattern past this size is not worth scanning with: hiding
  // the whole string, as for too many secrets of its own, is safer and
  // constant in the text length.
  const oversized = sources.length > 200 || combined.length > 8192;
  const searches = oversized ? [] : (sources.length > 200 ? [`(?=(${combined}))`] : sources).map(source => new RegExp(source, 'gi'));
  // Short texts (a server name, a finding line) still get individual
  // searches, built once; a long text with a huge set is hidden whole
  // instead of scanning it once per secret.
  let lazySearches: RegExp[] | null = null;
  return text => {
    if (oversized && text.length > 1024) return MASK;
    // The text is also read on its own, for a value no config field gave us.
    const own = new Set([...formats(text), ...namedValues(words(text), true)].filter(worthMasking));
    // Too many to replace one by one: hide the whole string.
    if (own.size > 200) return MASK;
    // Everything is looked up in the untouched text and hidden together:
    // hiding a piece first would stop the whole from being recognized.
    const spans: Array<[number, number]> = [];
    for (const secret of [...own, ...huge]) {
      for (let at = text.indexOf(secret); at >= 0; at = text.indexOf(secret, at + secret.length)) spans.push([at, at + secret.length]);
    }
    for (const search of oversized ? (lazySearches ??= sources.map(source => new RegExp(source, 'gi'))) : searches) for (const m of text.matchAll(search)) spans.push([m.index, m.index + (m[1] ?? m[0]).length]);
    if (spans.length === 0) return text;
    spans.sort((x, y) => x[0] - y[0]);
    const parts: string[] = [];
    let done = 0;
    for (let i = 0; i < spans.length;) {
      const start = spans[i][0];
      let end = spans[i][1];
      while (++i < spans.length && spans[i][0] < end) end = Math.max(end, spans[i][1]);
      parts.push(text.slice(done, start), MASK);
      done = end;
    }
    return parts.join('') + text.slice(done);
  };
}

/** Masks one line of text: a log line, an error, a listing. */
export const maskText = (text: string, known: string[] = [], loose: string[] = []) =>
  replacer([...known, ...namedValues(words(text)).filter(worthMasking)], loose)(text);

/** A parser's complaint without the source text it quotes, which can be half a key. */
export const parseReason = (message: string) => maskText(message.split('\n')[0].replace(/"[\s\S]*"/, '"..."'));

// Masking can make distinct results byte-identical, so the dedupe key must
// not be built from masked fields. maskReport records a hash of the
// unmasked identity here, keyed by the masked result object, so the hash
// never appears in JSON or text output. Re-masking propagates it instead
// of hashing the already-masked fields.
const identities = new WeakMap<ServerScanResult, string>();

const identityDigest = (result: ServerScanResult): string =>
  crypto.createHash('sha256').update(JSON.stringify(
    [result.configPath, result.toolName, result.serverName, result.findings ?? []])).digest('hex');

/** Collision-free identity for a masked result, or its fields when it never went through maskReport. */
export function resultIdentity(result: ServerScanResult): string {
  return identities.get(result)
    ?? `${result.configPath}:${result.toolName}:${result.serverName}:${JSON.stringify(result.findings)}`;
}

/** The report as it may be shown or written: no string in it holds a credential. */
export function maskReport(report: ScanReport, servers: ResolvedServer[] = []): ScanReport {
  const secrets = servers.flatMap(secretsIn);
  const mask = replacer(secrets, servers.flatMap(wordsIn));
  // A server's name and where its config was found are how a reader finds it,
  // not text from inside the entry: another entry's words do not blank them.
  const where = replacer(secrets);
  const unmasked = report.results;
  const clean = (value: unknown): unknown => {
    if (typeof value === 'string') return mask(value);
    if (Array.isArray(value)) return value.map(clean);
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => {
      // A finding stays the same finding: only the words shown may change.
      if (k === 'id' || k === 'severity') return [k, v];
      return [k, (k === 'serverName' || k === 'toolName' || k === 'configPath') && typeof v === 'string' ? where(v) : clean(v)];
    }));
    return value;
  };
  const maskedResults = clean(unmasked) as ScanReport['results'];
  unmasked.forEach((original, i) => {
    const masked = maskedResults[i];
    if (masked && typeof masked === 'object') {
      identities.set(masked, identities.get(original) ?? identityDigest(original));
    }
  });
  return { ...report, results: maskedResults };
}
