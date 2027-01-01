// Decides whether a package name is a misspelling of a trusted one. The whole
// name counts, scope included: only the scope's owner can publish under it, so
// the same base name under another scope is a different package, not a typo.

export interface Lookalike { target: string; reason: string }

const HOMOGLYPHS: Record<string, string> = {
  '\u0430': 'a', '\u03b1': 'a', '\u00e0': 'a', '\u00e1': 'a', '\u00e2': 'a', '\u00e7': 'c', '\u0441': 'c',
  '\u0435': 'e', '\u03b5': 'e', '\u00e8': 'e', '\u00e9': 'e', '\u00ea': 'e',
  '1': 'i', 'l': 'i', '!': 'i', '\u00ec': 'i', '\u00ed': 'i', '\u00ee': 'i', '\u0456': 'i', '\u00f1': 'n', '\u0144': 'n',
  '0': 'o', '\u03bf': 'o', '\u043e': 'o', '\u00f8': 'o', '\u00f3': 'o', '\u00f4': 'o', '\u0440': 'p',
  '5': 's', '$': 's', '\u0455': 's', '7': 't', '\u00fc': 'u', '\u00fa': 'u', '\u00fb': 'u', '\u03c5': 'u', '\u03bd': 'v',
};
const OFFICIAL_SCOPE = '@modelcontextprotocol';
const plain = (s: string) => [...s].map(c => HOMOGLYPHS[c] ?? c).join('');
const joined = (s: string) => s.replace(/[-_./@]/g, '');
const tokens = (s: string) => s.split(/[-_./@]+/).filter(Boolean);
const scopeOf = (s: string) => (s.startsWith('@') ? s.slice(0, s.indexOf('/')) : '');

/** Edit distance where swapping two neighbors counts as one edit. */
export function typoDistance(a: string, b: string): number {
  let prev: number[] = [];
  let row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const before = prev;
    prev = row;
    row = [i];
    for (let j = 1; j <= b.length; j++) {
      row[j] = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) row[j] = Math.min(row[j], before[j - 2] + 1);
    }
  }
  return row[b.length];
}

const isSwapOrDouble = (a: string, b: string) => {
  if (a.length === b.length) return [...a].sort().join('') === [...b].sort().join('') && typoDistance(a, b) === 1;
  const [short, long] = a.length < b.length ? [a, b] : [b, a];
  return long.length === short.length + 1 && [...long].some((c, i) => c === long[i - 1] && long.slice(0, i) + long.slice(i + 1) === short);
};

/** Edits between two words if they read as a typo of each other, else null. */
function wordTypo(a: string, b: string): number | null {
  // "maps" and "map", "s3" and "s4" are different things, not slips.
  if (a === `${b}s` || b === `${a}s` || a.replace(/\d/g, '') === b.replace(/\d/g, '')) return null;
  const length = Math.max(a.length, b.length);
  // Short words are all one edit apart, so only a swap, a doubled letter or a
  // letter dropped from a four letter word ("tie" for "time") counts.
  if (length <= 4) return length >= 3 && (isSwapOrDouble(a, b) || (a.length === 3 && b.length === 4 && typoDistance(a, b) === 1)) ? 1 : null;
  const distance = typoDistance(a, b);
  return distance <= (length >= 12 ? 2 : 1) ? distance : null;
}

const vocabularies = new WeakMap<object, Set<string>>();

// A word two trusted names already use ("mssql", "stack") is a real word, so
// swapping it for a neighbor ("mysql", "slack") is a choice and not a slip.
function vocabulary(targets: Iterable<string>): Set<string> {
  const cached = vocabularies.get(targets as object);
  if (cached) return cached;
  const counts = new Map<string, number>();
  for (const target of targets) for (const t of new Set(tokens(target))) counts.set(t, (counts.get(t) ?? 0) + 1);
  const words = new Set([...counts].filter(([, n]) => n >= 2).map(([t]) => t));
  vocabularies.set(targets as object, words);
  return words;
}

// Word by word, so "redis" and "reddit" behind a long shared prefix stay apart.
function tokenTypo(name: string, target: string, words: Set<string>): boolean {
  const a = tokens(name);
  const b = tokens(target);
  if (a.length !== b.length) return false;
  let edits = 0;
  for (let i = 0; i < a.length; i++) {
    if (a[i] === b[i]) continue;
    const d = words.has(a[i]) ? null : wordTypo(a[i], b[i]);
    if (d === null) return false;
    edits += d;
  }
  return edits > 0 && edits <= 2;
}

function compare(name: string, target: string, words: Set<string>): string | null {
  if (plain(name) === plain(target)) return 'homoglyph substitution';
  const a = joined(name);
  const b = joined(target);
  if (a === b) return a.length >= 6 ? 'missing or extra hyphen' : null;
  if (tokenTypo(name, target, words)) return 'character substitution/omission';
  // A dropped separator and a typo together: compare the letters alone.
  if (tokens(name).length !== tokens(target).length && a !== `${b}s` && b !== `${a}s`
    && Math.max(a.length, b.length) >= 10 && typoDistance(a, b) <= 1) return 'character substitution/omission';
  return null;
}

/** Targets are tried in order, so put the best known names first. */
export function findLookalike(name: string, targets: Iterable<string>): Lookalike | null {
  const scope = scopeOf(name);
  const words = vocabulary(targets);
  for (const target of targets) {
    const targetScope = scopeOf(target);
    // Losing or gaining a scope only impersonates the official one: many
    // publishers ship both "@x/y" and "x-y".
    if (Boolean(scope) === Boolean(targetScope) || targetScope === OFFICIAL_SCOPE) {
      const reason = compare(name, target, words);
      if (reason) return { target, reason };
    }
    if (!scope && target.startsWith(`${OFFICIAL_SCOPE}/server-`)) {
      const base = target.slice(OFFICIAL_SCOPE.length + 1);
      const reason = name === base ? 'official package name without its scope' : compare(name, base, words);
      if (reason) return { target, reason };
    }
  }
  // A scope dressed up as the official one, whatever the package is called.
  if (scope && scope !== OFFICIAL_SCOPE && joined(scope).includes(joined(OFFICIAL_SCOPE))) {
    return { target: `${OFFICIAL_SCOPE}/*`, reason: 'scope imitating the official one' };
  }
  return null;
}
