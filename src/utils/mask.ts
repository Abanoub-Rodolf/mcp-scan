// The one place that keeps a credential out of what mcp-scan prints or writes.
// Findings and the connection block both quote the config, so the finished
// report is masked as a whole instead of each scanner remembering to.
// Every scan here is a single pass: a megabyte argument must not stall it.
import type { ResolvedServer } from '../types/config.js';
import type { ScanReport } from '../types/scan-result.js';
import { SECRET_PATTERNS } from '../data/secret-patterns.js';
import { PEM_HEADER, entropyBits, isReference, isSecretName, keyValuePassword, looksSecret } from './secret-values.js';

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
    for (const m of text.matchAll(regex)) {
      // A key longer than the published format is still masked whole.
      let end = m.index + m[0].length;
      while (end < text.length && TAIL.test(text[end])) end++;
      out.push(text.slice(m.index, end));
    }
  }
  const pem = PEM_HEADER.exec(text);
  if (pem) out.push(text.slice(pem.index));
  for (const m of text.matchAll(/LS0tLS1CRUdJTi[A-Za-z0-9+/]+={0,2}/g)) out.push(m[0]);
  for (const m of text.matchAll(/:\/\/([^\s/?#"']*)@/g)) {
    const colon = m[1].indexOf(':');
    if (colon >= 0) out.push(m[1].slice(colon + 1));
    else if (m[1].length >= 8) out.push(m[1]);
  }
  for (const m of text.matchAll(/\b(?:Bearer|Basic)\s+([A-Za-z0-9+/._~-]{8,}={0,2})/g)) out.push(m[1]);
  return out;
}

const named = (key: string) => key.length <= 100 && isSecretName(key.replace(/^[^A-Za-z-]+/, ''));

// Values filed under a secret's name: --flag v, NAME=v, "Header: v", ?key=v.
function namedValues(words: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const parts = words[i].split(/[=]/);
    // The first secret name takes the rest of the word, later ones included.
    const at = parts.findIndex((part, p) => p + 1 < parts.length && named(part.slice(-200).split(/[?&;]/).pop()!));
    if (at >= 0) out.push(parts.slice(at + 1).join('='));
    const header = words[i].endsWith(':') && named(words[i].slice(0, -1));
    const flag = words[i].startsWith('-') && !words[i].includes('=') && named(words[i]);
    if (!header && !flag) continue;
    const next = SCHEME.test(words[i + 1] ?? '') ? i + 2 : i + 1;
    if (words[next] !== undefined && !words[next].startsWith('-')) out.push(words[next]);
  }
  return out;
}

// Only a bare stand-in word or a reference is left readable: a real key can
// happen to contain "test123" or "example".
const worthMasking = (v: string) => v.length >= SHORTEST && !PLAIN.has(v.toLowerCase())
  && !/^(password|passwd|secret|changeme)$/i.test(v) && !isReference(v) && !/^(\.{0,2}|~)\/[A-Za-z._/-]*$/.test(v);

/** Every credential a config entry holds, wherever it stands. */
export function secretsIn(server: ResolvedServer): string[] {
  const args = (Array.isArray(server.args) ? server.args : Object.values(server.args ?? {}))
    .filter((a): a is string => typeof a === 'string');
  const pairs = [...Object.entries(server.env ?? {}), ...Object.entries(server.headers ?? {})]
    .filter((e): e is [string, string] => typeof e[1] === 'string');
  const texts = [server.name, server.type, server.command, server.url, ...args, ...pairs.flat()]
    .filter((t): t is string => typeof t === 'string');
  const words = texts.flatMap(t => t.split(/[\s"'`,;&|<>()]+/).filter(Boolean));

  const found = [...texts.flatMap(formats), ...namedValues(words)];
  for (const text of texts) {
    const password = keyValuePassword(text);
    if (password) found.push(password);
  }
  // A whole argument or value under a secret's name, spaces and all.
  args.forEach((a, i) => { if (i > 0 && args[i - 1].startsWith('-') && named(args[i - 1])) found.push(a); });
  // "--flag=v" keeps its whole value, and so does a field of a JSON argument.
  for (const text of texts) {
    const joined = /^(-{0,2}[A-Za-z][\w.-]{0,100})=([\s\S]+)$/.exec(text);
    if (joined && named(joined[1])) found.push(joined[2]);
    for (const m of text.matchAll(/"([^"\\]{1,100})"\s{0,20}:\s{0,20}"((?:[^"\\]|\\.)*)"/g)) {
      if (named(m[1])) found.push(m[2], JSON.stringify(JSON.parse(`"${m[2].replace(/[\x00-\x1f]/g, '')}"`)).slice(1, -1));
    }
  }
  // A whole command line in "command" does not say where its secret ends: take the rest.
  const line = server.command ?? '';
  for (const m of line.matchAll(/(?<!\S)(--?[A-Za-z][\w-]{0,60})(?:[ \t]{1,20}|=)/g)) {
    if (named(m[1])) { found.push(line.slice(m.index + m[0].length).trim()); break; }
  }
  for (const [key, value] of pairs) if (named(key) || looksSecret(value) && entropyBits(value) > 3.5) found.push(value);
  // No name and no known format: as random as the scanner already reports.
  for (const word of words) {
    const value = word.slice(word.lastIndexOf('=') + 1);
    if (value.length >= 20 && entropyBits(value) > 4.5) found.push(value);
  }
  return [...new Set(found.map(v => v.replace(/^["']|["']$/g, '')).filter(worthMasking))];
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Longest first, so a secret that contains a shorter one goes whole.
function replacer(secrets: string[]): (text: string) => string {
  const forms = new Set<string>();
  for (const s of secrets) {
    forms.add(s);
    try { forms.add(encodeURIComponent(s)); forms.add(decodeURIComponent(s)); } catch (_e) { /* not percent-encoded */ }
  }
  const all = [...forms].filter(s => s.length >= SHORTEST).sort((a, b) => b.length - a.length);
  const huge = all.filter(s => s.length > 2000);
  const small = all.filter(s => s.length <= 2000);
  // Case-insensitive: some checks lowercase names and hosts before quoting them.
  const regex = small.length > 0 ? new RegExp(small.map(escape).join('|'), 'gi') : null;
  return text => {
    let out = text;
    // Formats first: masking a piece of one would stop it being recognized.
    for (const s of formats(out).filter(worthMasking)) out = out.split(s).join(MASK);
    for (const s of huge) out = out.split(s).join(MASK);
    return regex ? out.replace(regex, MASK) : out;
  };
}

/** Masks one line of text: a log line, an error, a listing. */
export const maskText = (text: string, known: string[] = []) =>
  replacer([...known, ...namedValues(text.split(/[\s"'`,;&|<>()]+/).filter(Boolean)).filter(worthMasking)])(text);

/** A parser's complaint without the source text it quotes, which can be half a key. */
export const parseReason = (message: string) => maskText(message.split('\n')[0].replace(/"[\s\S]*"/, '"..."'));

/** The report as it may be shown or written: no string in it holds a credential. */
export function maskReport(report: ScanReport, servers: ResolvedServer[]): ScanReport {
  const mask = replacer(servers.flatMap(secretsIn));
  const clean = (value: unknown): unknown => {
    if (typeof value === 'string') return mask(value);
    if (Array.isArray(value)) return value.map(clean);
    if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, clean(v)]));
    return value;
  };
  return { ...report, results: clean(report.results) as ScanReport['results'] };
}
