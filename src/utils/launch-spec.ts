// The one place that answers "which remote packages does this launch run, and
// at what version text". Every scanner reads launches through here.
import { launcher, npxRunCandidates, parsePackageSpec, pickPackage, validatePackageName } from './npm-args.js';
import { unwrapCommands, Command } from './launch-wrappers.js';
import { dockerImages, pypiRuns } from './launch-runners.js';
import { couldBePackage, pendingFlag, positionals, tokenShaped, type Flags } from './arg-walk.js';

export { unwrapCommands, unwrapLaunch, isRunner } from './launch-wrappers.js';

export type Ecosystem = 'npm' | 'pypi' | 'jsr' | 'oci' | 'git';

export interface LaunchedPackage {
  ecosystem: Ecosystem;
  name: string;
  /** Version text as written: a version, range, tag, digest or git ref. */
  version: string | null;
  spec: string;
}

// A path is code already on this machine, and a bare ${VAR} names nothing.
const LOCAL = /^(\.{1,2}([\\/]|$)|\/|~|file:|[A-Za-z]:[\\/]|\$)/;
const GIT = /^(git(\+[a-z]+)?:\/\/|git\+|git@|github:|gitlab:|bitbucket:)|^https?:\/\/[^#@]+\.git([#@]|$)|^https?:\/\/(www\.)?(github|gitlab)\.com\/[^/]+\/[^/#]+\/?(#|$)/i;

function gitPackage(spec: string): LaunchedPackage {
  const hash = spec.indexOf('#');
  const body = hash < 0 ? spec : spec.slice(0, hash);
  // pip writes the ref as @ref after the path; npm writes it as #ref.
  const path = body.replace(/^[^:]+:\/\/[^/]*/, '');
  const at = path.lastIndexOf('@');
  const pipRef = at >= 0 ? path.slice(at + 1) : null;
  // pip's fragments (#egg=, #subdirectory=) are key=value and never a ref.
  const npmRef = hash >= 0 && !spec.slice(hash + 1).includes('=') ? spec.slice(hash + 1) : null;
  const name = pipRef ? body.slice(0, body.lastIndexOf('@')) : body;
  return { ecosystem: 'git', name, version: npmRef ?? pipRef, spec };
}

// "npm:x" and "name@npm:x" install x. Cut at the last one in a single step, so
// a spec made of thousands of prefixes cannot exhaust the stack.
function aliasTarget(spec: string): string {
  const at = spec.lastIndexOf('npm:');
  if (at < 0) return spec;
  const before = spec.slice(0, at);
  return at === 0 || before.endsWith('npm:') || /^(@[^/@]+\/)?[^@/]+@$/.test(before) ? spec.slice(at + 4) : spec;
}

export function npmPackage(written: string, ecosystem: 'npm' | 'jsr' = 'npm'): LaunchedPackage | null {
  const spec = aliasTarget(written);
  if (LOCAL.test(spec)) return null;
  // owner/repo without a scope is npm's GitHub shorthand.
  if (GIT.test(spec) || /^[A-Za-z0-9][\w.-]*\/[\w.-]+(#.*)?$/.test(spec)) return gitPackage(spec);
  // A tarball URL carries no version text to grade.
  if (/^https?:/i.test(spec)) return null;
  const at = spec.indexOf('@', 1);
  const name = parsePackageSpec(spec).name;
  // A range may hold spaces (">=1 <2"); a name never does.
  // Nor does it start with "." or "_": that is a file such as ".env".
  if (/\s|^[._]/.test(name)) return null;
  return { ecosystem, name, version: at > 0 && spec.slice(at + 1) ? spec.slice(at + 1) : null, spec };
}

export function pypiPackage(spec: string): LaunchedPackage | null {
  const direct = /^[A-Za-z0-9][\w.-]*(\[[^\]]*\])?\s*@\s*((git\+|https?:|file:).+)$/.exec(spec);
  const target = direct ? direct[2] : spec;
  if (GIT.test(target)) return gitPackage(target);
  const m = /^([A-Za-z0-9][\w.-]*)\s*(\[[^\]]*\]\s*)?(.*)$/.exec(spec);
  if (!m || LOCAL.test(spec) || direct || /^[\\/:]/.test(m[3])) return null;
  const rest = m[3].split(';')[0].trim();
  return { ecosystem: 'pypi', name: m[1], version: rest.replace(/^@\s*/, '') || null, spec };
}

// Options of bunx, pnpm dlx and yarn dlx. Any other may or may not take the next argument.
const DLX: Flags = {
  value: new Set(['--registry', '--dir', '-C', '--filter', '--reporter', '--cwd', '--allow-build', '--config', '--cache-dir', '--package', '-p']),
  bool: f => ['-y', '--yes', '-q', '--quiet', '-s', '--silent', '--bun', '--no-install', '--verbose', '--prefer-offline',
    '--prefer-online', '--offline', '--no-cache', '--shell-mode', '--recursive', '-r', '-w', '--workspace-root'].includes(f),
};

/** bunx, pnpm dlx, yarn dlx: --package names win, else the possible positionals. */
function dlxSpecs(args: string[]): string[] {
  const found = positionals(args, DLX);
  const end = found.length > 0 ? found[found.length - 1].index : args.length;
  const named: string[] = [];
  for (let i = 0; i < end; i++) {
    const a = args[i];
    if (a.startsWith('--package=') || a.startsWith('-p=')) named.push(a.slice(a.indexOf('=') + 1));
    else if ((a === '--package' || a === '-p') && i + 1 < args.length) named.push(args[++i]);
  }
  // With --package the last positional is only the bin, unless an unknown option may have eaten it.
  const rest = found.filter(p => couldBePackage(p) && (named.length === 0 || p.after !== null));
  return [...named, ...rest.map(p => p.word)];
}

// Subcommand position after global options, or -1. A word after an unknown
// option may be its value, so the search goes on past it.
function subcommand(args: string[], words: string[]): number {
  let after: string | null = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (words.includes(a)) return i;
    if (DLX.value.has(a)) { i++; after = null; }
    else if (a.startsWith('-')) after = pendingFlag(a, DLX);
    else if (after !== null) after = null;
    else return -1;
  }
  return -1;
}

const DENO: Flags = {
  value: new Set(['-c', '--config', '--import-map', '--lock', '--cert', '--seed', '--location', '--log-level', '-L',
    '--env-file', '--env', '--v8-flags', '--ext', '--node-modules-dir', '--vendor', '--preload', '--conditions']),
  bool: f => /^(-[AqrRENSWI]|--(allow|deny|no|unstable)(-[\w-]+)?|--quiet|--reload|--cached-only|--frozen|--watch)$/.test(f),
};

// Only npm: and jsr: name remote code, so every such word before the local script counts.
function denoPackages(args: string[]): Array<LaunchedPackage | null> {
  const verb = args.findIndex(a => a === 'run' || a === 'serve' || a === 'x');
  const out: Array<LaunchedPackage | null> = [];
  let after: string | null = null;
  for (let i = verb + 1; i < args.length; i++) {
    const a = args[i];
    const m = /^(npm|jsr):\/?(@[^/]+\/[^/]+|[^@/][^/]*)/.exec(a);
    if (m) {
      out.push(npmPackage(m[2], m[1] as 'npm' | 'jsr'));
      if (after === null) break;
      after = null;
    } else if (DENO.value.has(a)) { i++; after = null; }
    else if (a.startsWith('-')) after = pendingFlag(a, DENO);
    else if (after !== null) after = null;
    else break;
  }
  return out;
}

function packagesFor({ command, args }: Command): Array<LaunchedPackage | null> {
  const name = launcher(command);
  const npm = (specs: string[]) => specs.map(s => npmPackage(s));
  switch (name) {
    case 'npx':
    case 'npm':
      return npm(npxRunCandidates(args, command));
    case 'bunx':
    case 'pnpx':
      return npm(dlxSpecs(args));
    case 'bun':
    case 'pnpm':
    case 'yarn': {
      const at = subcommand(args, name === 'bun' ? ['x'] : ['dlx']);
      if (at < 0) return [];
      // Only --package survives from before the subcommand: no package can sit there.
      const named = args.slice(0, at).filter((a, i, before) => /^(--package|-p)(=|$)/.test(a) || /^(--package|-p)$/.test(before[i - 1] ?? ''));
      return npm(dlxSpecs([...named, ...args.slice(at + 1)]));
    }
    case 'uvx':
    case 'uv':
    case 'pipx':
      return pypiRuns(name, args).map(s => pypiPackage(s));
    case 'deno':
      return denoPackages(args);
    case 'docker':
    case 'podman':
      return dockerImages(args);
    default:
      return [];
  }
}

export function launchedPackages(command: unknown, args: unknown): LaunchedPackage[] {
  const seen = new Map<string, LaunchedPackage>();
  for (const c of unwrapCommands(command, args)) {
    for (const p of packagesFor(c)) {
      if (p && !seen.has(`${p.ecosystem} ${p.spec}`)) seen.set(`${p.ecosystem} ${p.spec}`, p);
    }
  }
  return [...seen.values()];
}

/**
 * The one npm package the registry, OSV and trust checks look up, with the
 * unwrapped command that launches it.
 */
export function primaryNpm(command: unknown, args: unknown): { spec: string; via: Command } | undefined {
  for (const via of unwrapCommands(command, args)) {
    const specs = packagesFor(via).flatMap(p => (p?.ecosystem === 'npm' ? [p.spec] : []));
    const spec = pickPackage(specs);
    // An npm: alias is looked up under the real package it installs.
    const real = spec === undefined ? undefined : npmPackage(spec)?.spec ?? spec;
    if (real) return { spec: real, via };
  }
  return undefined;
}

/**
 * The only text from a config that may go online: a package name that is a
 * valid name and does not look like a token. Never a version, never an argument.
 */
export function onlineName(spec: string): string | null {
  const checked = validatePackageName(spec);
  return checked.valid && !tokenShaped(checked.name) ? checked.name : null;
}

/** Every word of a launch, for the blocklist: no parser mistake can hide a name from it. */
export function mentionedNames(command: unknown, args: unknown): string[] {
  const list = Array.isArray(args) ? args : args && typeof args === 'object' ? Object.values(args) : [];
  return [command, ...list].flatMap(a => (typeof a === 'string' ? a.split(/[\s;&|()<>"'`=,]+/) : []))
    .filter(Boolean)
    .map(w => parsePackageSpec(aliasTarget(w).replace(/^jsr:/, '')).name);
}
