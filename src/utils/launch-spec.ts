// The one place that answers "which remote packages does this launch run, and
// at what version text". Every scanner reads launches through here.
import { launcher, npxPackageCandidates, parsePackageSpec, pickPackage } from './npm-args.js';
import { unwrapCommands, Command } from './launch-wrappers.js';
import { dockerImages, pypiRuns } from './launch-runners.js';

export { unwrapCommands } from './launch-wrappers.js';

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

export function npmPackage(spec: string, ecosystem: 'npm' | 'jsr' = 'npm'): LaunchedPackage | null {
  const alias = /^(?:@[^/@]+\/)?[^@/]+@npm:(.+)$/.exec(spec) ?? /^npm:(.+)$/.exec(spec);
  if (alias) return npmPackage(alias[1], ecosystem);
  if (LOCAL.test(spec)) return null;
  // owner/repo without a scope is npm's GitHub shorthand.
  if (GIT.test(spec) || /^[A-Za-z0-9][\w.-]*\/[\w.-]+(#.*)?$/.test(spec)) return gitPackage(spec);
  // A tarball URL carries no version text to grade.
  if (/^https?:/i.test(spec)) return null;
  const at = spec.indexOf('@', 1);
  const name = parsePackageSpec(spec).name;
  // A range may hold spaces (">=1 <2"); a name never does.
  if (/\s/.test(name)) return null;
  return { ecosystem, name, version: at > 0 && spec.slice(at + 1) ? spec.slice(at + 1) : null, spec };
}

export function pypiPackage(spec: string): LaunchedPackage | null {
  const direct = /^[A-Za-z0-9][\w.-]*(\[[^\]]*\])?\s*@\s*((git\+|https?:|file:).+)$/.exec(spec);
  const target = direct ? direct[2] : spec;
  if (GIT.test(target)) return gitPackage(target);
  const m = /^([A-Za-z0-9][\w.-]*)\s*(\[[^\]]*\])?\s*(.*)$/.exec(spec);
  if (!m || LOCAL.test(spec) || direct || /^[\\/:]/.test(m[3])) return null;
  const rest = m[3].split(';')[0].trim();
  return { ecosystem: 'pypi', name: m[1], version: rest.replace(/^@\s*/, '') || null, spec };
}

// Value-taking flags before the package for the npm-style runners.
const DLX_VALUE = new Set(['--registry', '--dir', '-C', '--filter', '--reporter', '--cwd', '--allow-build', '--config', '--cache-dir']);

/** bunx, pnpm dlx, yarn dlx: --package names win, else the first positional. */
function dlxSpecs(args: string[]): string[] {
  const named: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith('--package=') || a.startsWith('-p=')) named.push(a.slice(a.indexOf('=') + 1));
    else if ((a === '--package' || a === '-p') && i + 1 < args.length) named.push(args[++i]);
    else if (DLX_VALUE.has(a)) i++;
    else if (!a.startsWith('-')) return named.length > 0 ? named : [a];
  }
  return named;
}

// Subcommand position after global options, or -1.
function subcommand(args: string[], words: string[]): number {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (words.includes(a)) return i;
    if (a === '--package' || a === '-p' || DLX_VALUE.has(a)) i++;
    else if (!a.startsWith('-')) return -1;
  }
  return -1;
}

const DENO_VALUE = new Set(['-c', '--config', '--import-map', '--lock', '--cert', '--seed', '--location', '--log-level', '-L']);

function denoPackages(args: string[]): Array<LaunchedPackage | null> {
  const start = args.findIndex(a => a === 'run' || a === 'serve' || a === 'x');
  for (let i = start + 1; start >= 0 && i < args.length; i++) {
    const a = args[i];
    if (DENO_VALUE.has(a)) { i++; continue; }
    if (a.startsWith('-')) continue;
    const m = /^(npm|jsr):\/?(@[^/]+\/[^/]+|[^@/][^/]*)/.exec(a);
    return m ? [npmPackage(m[2], m[1] as 'npm' | 'jsr')] : [];
  }
  return [];
}

function packagesFor({ command, args }: Command): Array<LaunchedPackage | null> {
  const name = launcher(command);
  const npm = (specs: string[]) => specs.map(s => npmPackage(s));
  switch (name) {
    case 'npx':
    case 'npm':
      return npm(npxPackageCandidates(args, command));
    case 'bunx':
    case 'pnpx':
      return npm(dlxSpecs(args));
    case 'bun':
      return args[0] === 'x' ? npm(dlxSpecs(args.slice(1))) : [];
    case 'pnpm':
    case 'yarn': {
      const at = subcommand(args, ['dlx']);
      // --package may sit before dlx, so it is kept while the subcommand goes.
      return at < 0 ? [] : npm(dlxSpecs([...args.slice(0, at), ...args.slice(at + 1)]));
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
    if (spec) return { spec: npmPackage(spec)?.spec ?? spec, via };
  }
  return undefined;
}

const RUNNERS = new Set(['npx', 'npm', 'bunx', 'bun', 'pnpm', 'pnpx', 'yarn', 'uvx', 'uv', 'pipx', 'deno', 'docker', 'podman']);
export const isRunner = (command: string) => RUNNERS.has(launcher(command));
