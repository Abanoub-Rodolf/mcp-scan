// Reading a command line whose options we may not know. An option we never
// heard of might take the next argument, so that argument and the one after it
// can both be the package. Nothing here ever gives up on a line.
import { SECRET_PATTERNS } from '../data/secret-patterns.js';
import { isSecretName } from './secret-values.js';

export interface Flags {
  /** Options whose next argument is their value. */
  value: Set<string>;
  /** Options that take nothing. */
  bool: (flag: string) => boolean;
}

export interface Positional {
  word: string;
  index: number;
  /** The unknown option that may own this word as its value, or null. */
  after: string | null;
}

/** The unknown option a dash argument leaves waiting, or null. */
export const pendingFlag = (arg: string, flags: Flags) =>
  arg === '--' || arg.includes('=') || flags.bool(arg) ? null : arg;

/**
 * Every positional an unknown option may have eaten, then the first one no
 * option can own. What follows that one belongs to the launched program.
 */
export function positionals(args: string[], flags: Flags, start = 0): Positional[] {
  const out: Positional[] = [];
  let after: string | null = null;
  for (let i = start; i < args.length; i++) {
    const a = args[i];
    if (a.length > 1 && a.startsWith('-')) {
      if (flags.value.has(a)) {
        i++;
        after = null;
      } else after = pendingFlag(a, flags);
      continue;
    }
    out.push({ word: a, index: i, after });
    if (after === null) break;
    after = null;
  }
  return out;
}

// Hex, base64 and provider formats: never a package somebody published.
export function tokenShaped(word: string): boolean {
  return /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}/i.test(word)
    || /[0-9a-f]{24,}/i.test(word)
    || (/[A-Za-z0-9+/]{24,}/.test(word) && /\d/.test(word) && !word.startsWith('@'))
    || SECRET_PATTERNS.some(p => !p.keyContext && p.regex.test(word));
}

/** A word that may be the value of an unknown option is graded only if it could name a package. */
export function couldBePackage(p: Positional): boolean {
  if (p.after === null) return true;
  // An image digest is long hex by design.
  return !isSecretName(p.after) && !tokenShaped(p.word.split('@sha256:')[0]) && !p.word.includes('=') && !/\s/.test(p.word);
}
