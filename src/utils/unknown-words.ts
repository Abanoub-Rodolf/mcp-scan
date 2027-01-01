// Recognising a secret by the place it stands in never ends: every launcher has
// another one. So the question is turned around. Each word of a config is hidden
// unless it is known to be safe. When unsure: hide.
import { COMMON_PAIRS, FILE_TYPES, QUERY_NAMES, SAFE_WORDS } from '../data/safe-words.js';
import { NPX_BOOL_OPTS, launcher } from './npm-args.js';
import { launchedPackages } from './launch-spec.js';
import { isSecretName } from './secret-values.js';

const SHORTEST = 4;
// Nothing a reader needs is longer than this, and a hostile one costs no time.
const LONGEST = 400;
const EDGE = /["'`;&|<>(),]/;
const SPLIT = /["'`;&|<>(),]+/;
const NUMBER = /^(\d{1,5}(:\d{1,5})*|v?\d{1,4}(\.\d{1,4}){1,3})$/;
const ADDRESS = /^(localhost|(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?)(:\d{1,5})?$|^\[?[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}\]?(:\d{1,5})?$/i;
// The whole word is one reference. "$Xk9a" is not: no one names a variable so.
const REFERENCE = /^(\$\{((env|input):)?[A-Za-z_][\w.-]{0,60}\}|\$[Ee][Nn][Vv]:[A-Za-z_]\w{0,60}|\$([A-Z_][A-Z0-9_]{0,60}|[a-z_]{1,60})|%[A-Za-z_]\w{0,60}(\(x86\))?%|![A-Za-z_]\w{0,60}!|\{\{[\w.-]{0,60}\}\})$/;
// What a shell writes between words. Any other sign alone is part of something.
const OPERATOR = /^(\d?>{1,2}(&\d)?|&&|\|\||[&|;<>$={}[\]]|--?|\.{1,2}|\$@|=>)$/;
const SPACED_REFERENCE = /\{\{\s{0,5}[A-Za-z_][\w.-]{0,60}\s{0,5}\}\}/g;
// DB_PASSWORD, db-password, X-Api-Key: a name, which only says where a secret goes.
const NAME_SHAPE = /^([A-Z][A-Z0-9]*(_[A-Z0-9]+)+|[a-z]+([-_][a-z]+)+|[A-Z][A-Za-z]{0,3}(-[A-Z][A-Za-z]*)+)$/;
const FLAG = /^(-[A-Za-z0-9?]|\/[A-Za-z?])$/;
const LONG_FLAG = /^--[A-Za-z][A-Za-z0-9]*(-[A-Za-z0-9]+)*$/;
// "org/repo" or "Europe/Budapest": words with no fixed start, so nothing odd may be in them.
const WORD_PATH = /^([A-Z]?[a-z]+\d{0,3}|\d{1,4})([._/\\-]([A-Z]?[a-z]+\d{0,3}|\d{1,4}))*$/;
const URL_ = /^([A-Za-z][\w+.-]{0,20}):\/\/([\s\S]*)$/;
const LAUNCHER_FLAGS = new Set([...NPX_BOOL_OPTS, '--package', '-p', '--from', '--with', '--rm', '-i', '-t', '-it', '--init', '--']);

// A word as people write them: few capital humps, vowels, common letter pairs.
function readsAsWords(text: string, enough = 8): boolean {
  const humps = text.match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+/g) ?? [];
  const letters = humps.reduce((sum, h) => sum + h.length, 0);
  if (letters >= 6 && letters / humps.length < (humps.length > 2 ? 3.5 : 3)) return false;
  if (letters >= 8 && humps.filter(h => h.length <= 2).length >= 2) return false;
  let pairs = 0;
  let common = 0;
  for (const hump of humps) {
    const h = hump.toLowerCase();
    if (h.length >= 6 && !/[aeiouy]/.test(h)) return false;
    for (let i = 1; i < h.length; i++, pairs++) if (COMMON_PAIRS.has(h.slice(i - 1, i + 1))) common++;
  }
  // A folder name under 8 letters holds too little to judge.
  return letters < enough || pairs < 5 || common / pairs >= 0.5;
}

// One folder or file name. Letters and digits taking turns is a random string.
function plainSegment(segment: string): boolean {
  if (/^(\.{0,2}|~|[A-Za-z]:)$/.test(segment) || SAFE_WORDS.has(segment.toLowerCase()) || REFERENCE.test(segment)) return true;
  // "@scope" and "name@version" are the only places for "@".
  if (segment.length > 100 || !/^@?[\p{L}\p{N}._][\p{L}\p{N}._-]*(@[\p{L}\p{N}._-]+)?$/u.test(segment)) return false;
  const parts = segment.split(/[._@-]+/).filter(Boolean);
  if (!parts.every(p => SAFE_WORDS.has(p.toLowerCase()) || /^(\d{1,8}|\p{L}+\d{0,4}|\d{1,2}\p{L}{1,3})$/u.test(p))) return false;
  return readsAsWords(parts.filter(p => !SAFE_WORDS.has(p.toLowerCase())).join(' '));
}

const segments = (path: string) => path.split(/[/\\]/);

function isKnown(text: string, found: Set<string>): boolean {
  if (text === '' || found.has(text) || SAFE_WORDS.has(text.toLowerCase())) return true;
  if (text.length > LONGEST) return false;
  if (OPERATOR.test(text)) return true;
  if (NUMBER.test(text) || ADDRESS.test(text) || REFERENCE.test(text) || FLAG.test(text)) return true;
  if (LONG_FLAG.test(text)) return isSecretName(text) || readsAsWords(text);
  if (NAME_SHAPE.test(text) && isSecretName(text)) return true;
  if (/[/\\]/.test(text)) {
    // A path from a fixed start, or a file: every part must read as a name.
    // Anything else with a slash, such as base64, is also judged as one word.
    const rooted = /^([/\\~.@]|[A-Za-z]:|\$|%)/.test(text) || FILE_TYPES.test(text);
    return !text.includes(':/') && segments(text).every(plainSegment)
      && (rooted || WORD_PATH.test(text) && readsAsWords(segments(text).filter(s => !SAFE_WORDS.has(s.toLowerCase())).join(' '), 0));
  }
  const type = FILE_TYPES.exec(text);
  return type !== null && plainSegment(text.slice(0, type.index));
}

interface Judge { found: Set<string>; hidden: Set<string> }

function hide(text: string, j: Judge): true {
  if (text.length >= SHORTEST && !j.found.has(text)) j.hidden.add(text);
  return true;
}

// Scheme, host, port and readable path segments stay. User info, query values
// and unknown query names never do.
function address(url: RegExpExecArray, j: Judge): boolean {
  let rest = url[2];
  let unknown = false;
  const part = (text: string) => { if (!REFERENCE.test(text)) unknown = hide(text, j); };
  // WHATWG URL parsing treats a backslash as a slash for http(s), so a
  // backslash ends the authority and starts the path, just like a slash.
  const end = (s: string) => { const at = s.search(/[/?#\\]/); return at < 0 ? s.length : at; };
  // Only an "@" in the authority is userinfo; one in the path or query
  // must not make everything before it look like credentials.
  const at = rest.slice(0, end(rest)).lastIndexOf('@');
  if (at >= 0) {
    const user = rest.slice(0, at);
    const split = user.indexOf(':');
    for (const text of split < 0 ? [user] : [user.slice(0, split), user.slice(split + 1)]) part(text);
    rest = rest.slice(at + 1);
  }
  const authority = rest.slice(0, end(rest));
  if (!/^(\[[^\]]*\]|[^:\\]*)(:\d{1,5}|:\$\{\w+\})?$/.test(authority)) unknown = hide(authority, j);
  const tail = rest.slice(authority.length);
  const query = tail.search(/[?#]/);
  for (const segment of (query < 0 ? tail : tail.slice(0, query)).split(/[\\/]/)) {
    if (!plainSegment(segment)) unknown = hide(segment, j);
  }
  for (const pair of query < 0 ? [] : tail.slice(query + 1).split(/[?&#]/)) {
    const eq = pair.indexOf('=');
    const name = eq < 0 ? pair : pair.slice(0, eq);
    if (name && !QUERY_NAMES.has(name.toLowerCase())) unknown = hide(name, j);
    const value = eq < 0 ? '' : pair.slice(eq + 1);
    // Numeric and boolean values are hidden too: a PIN or OTP is numeric.
    // part() still keeps references readable.
    if (value) part(value);
  }
  return unknown;
}

/** Judges one word; returns whether anything in it had to be hidden. */
function judge(word: string, j: Judge, depth = 0): boolean {
  let from = 0;
  let to = word.length;
  while (from < to && EDGE.test(word[from])) from++;
  while (to > from && EDGE.test(word[to - 1])) to--;
  const text = word.slice(from, to);
  if (isKnown(text, j.found)) return false;
  // Too short to hide alone, but the signs around it belong to it.
  const whole = () => hide(text.length >= SHORTEST ? text : word, j);
  if (text.length > LONGEST || depth > 6) return whole();

  const url = URL_.exec(text);
  if (url) return address(url, j);
  const eq = text.indexOf('=');
  if (eq > 0 && isKnown(text.slice(0, eq), j.found)) return judge(text.slice(eq + 1), j, depth + 1);

  const parts = text.split(SPLIT).filter(Boolean);
  if (parts.length > 1) {
    // A lone character between signs is no word anyone wrote.
    let unknown = parts.some(p => p.length < 2);
    for (const part of parts) unknown = judge(part, j, depth + 1) || unknown;
    return unknown ? whole() : false;
  }
  // "Name:value" and -HName:v.
  const colon = /^([A-Za-z][\w-]{0,60}):(?![/\\])([\s\S]*)$/.exec(text);
  if (colon && isKnown(colon[1], j.found)) return judge(colon[2], j, depth + 1);
  // Only a folder, a port, an assignment or a header follows a flag letter so.
  const glued = /^-[A-Za-z](?=[/~.$\d]|[^=:]*[=:])([\s\S]+)$/.exec(text);
  // A short tail is not found again behind its flag letter.
  if (glued) return judge(glued[1], j, depth + 1) && (glued[1].length >= 8 || whole());
  // host:container:ro and PATH lists.
  if (text.includes(':') && !text.startsWith('-')) {
    const list = text.replace(/^[A-Za-z]:(?=[/\\])/, '').split(':');
    if (list.length > 1 && list.every(p => p !== '' && isKnown(p, j.found))) return false;
  }
  if (/^([/\\~.@]|[A-Za-z]:)/.test(text) && /[/\\]/.test(text) && !text.includes(':/')) {
    // A real path: only the part that does not read as a name goes.
    let unknown = false;
    for (const segment of segments(text)) if (!plainSegment(segment)) unknown = hide(segment.length >= SHORTEST ? segment : text, j);
    return unknown;
  }
  if (eq > 0) judge(text.slice(eq + 1), j, depth + 1);
  return whole();
}

// The package, image or script the launch parser found, unless a flag nobody
// knows stands before it: that flag may own the word.
function packages(command: string | undefined, args: string[]): Set<string> {
  const found = new Set<string>();
  for (const p of launchedPackages(command, args)) {
    const at = args.indexOf(p.spec);
    const before = at > 0 ? args[at - 1] : '';
    if (before.startsWith('-') && !before.includes('=') && !LAUNCHER_FLAGS.has(before)) continue;
    for (const text of [p.spec, p.name, p.version]) if (text && !text.includes('://') && !text.includes('@git')) found.add(text);
  }
  // "python -m name" runs a module: its name is the script name.
  const module = /^py(thon[\d.]*)?$/.test(launcher(command)) && args.includes('-m') ? args[args.indexOf('-m') + 1] : undefined;
  if (module && plainSegment(module)) found.add(module);
  // The program itself, when it reads as one.
  if (command && !/\s/.test(command) && plainSegment(command)) found.add(command);
  return found;
}

/**
 * Every word of these strings that is not known to be safe. "launch" tells the
 * package parser what is started.
 */
export function unknownWords(texts: string[], command: string | undefined, args: string[]): string[] {
  const j: Judge = { found: packages(command, args), hidden: new Set() };
  const seen = new Set<string>();
  for (const text of texts) {
    for (const m of text.replace(SPACED_REFERENCE, ' ').matchAll(/\S+/g)) {
      if (seen.has(m[0])) continue;
      seen.add(m[0]);
      judge(m[0], j);
    }
  }
  return [...j.hidden];
}
