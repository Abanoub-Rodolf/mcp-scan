import { OFFICIAL_SERVERS, TRUSTED_COMMUNITY_SERVERS } from '../data/official-servers.js';
import { KNOWN_MALICIOUS_PACKAGES } from '../data/known-malicious.js';
import { couldBePackage } from './arg-walk.js';

// npx/npm options whose value is the next arg, not the package.
const NPX_VALUE_OPTS = new Set([
    '--registry', '--cache', '--userconfig', '--prefix', '-w', '--workspace', '--loglevel', '--before',
  '--otp', '--tag', '--node-options', '--script-shell', '--proxy', '--https-proxy', '--cafile', '--include', '--shell', '-C', '--globalconfig', '--omit', '--fetch-timeout', '--fetch-retries',
  '--scope', '--auth-type', '--install-strategy', '--min-release-age', '--audit-level', '--ca', '--cert', '--key', '--cpu', '--os', '--libc',
  '--noproxy', '--local-address', '--user-agent', '--maxsockets', '--fetch-retry-mintimeout', '--fetch-retry-maxtimeout',
]);
// Flags that take no value. A dash flag in neither set might take one, so the
// package is then ambiguous and the riskiest candidate is graded.
export const NPX_BOOL_OPTS = new Set([
  '-y', '--yes', '--no', '--no-install', '-q', '--quiet', '--silent', '--verbose', '-d', '-f', '--force', '--offline',
  '--prefer-online', '--prefer-offline', '--no-audit', '--no-fund', '--ignore-scripts', '--legacy-peer-deps', '--json',
  '-g', '--global', '--workspaces', '-ws', '--include-workspace-root', '--if-present', '--dry-run', '--no-update-notifier',
  '--ignore-existing', '--no-progress', '--foreground-scripts', '--strict-peer-deps',
  '--audit', '--fund', '--timing', '--color', '--strict-ssl', '--usage', '--long', '--parseable', '--unicode', '--progress',
]);
// npm subcommands that run no package. npm resolves unique prefixes and
// aliases of exec/init too, so those are matched loosely below instead.
const NPM_NON_EXEC_SUBS = new Set([
  'install', 'i', 'in', 'ins', 'inst', 'add', 'ci', 'run', 'run-script', 'rum', 'urn', 'test', 't', 'tst', 'start', 'stop',
  'restart', 'view', 'info', 'v', 'ls', 'list', 'la', 'll', 'update', 'up', 'upgrade', 'uninstall', 'remove', 'rm', 'un',
  'publish', 'pack', 'audit', 'outdated', 'cache', 'config', 'set', 'get', 'login', 'logout', 'whoami', 'version', 'help',
  'link', 'ln', 'prune', 'dedupe', 'explain', 'why', 'doctor', 'fund', 'search', 's', 'se', 'find', 'pkg', 'prefix', 'root',
  'bin', 'repo', 'docs', 'home', 'bugs', 'rebuild', 'shrinkwrap', 'star', 'stars', 'unstar', 'team', 'token', 'unpublish',
  'hook', 'org', 'owner', 'access', 'adduser', 'completion', 'diff', 'edit', 'explore', 'query', 'sbom', 'ping', 'profile',
  'deprecate', 'dist-tag', 'find-dupes', 'install-test', 'it', 'install-ci-test', 'cit', 'sit',
]);
const isExecSub = (w: string) => w === 'x' || (w.length >= 2 && 'exec'.startsWith(w));
const isCreateSub = (w: string) => w === 'innit' || (w.length >= 2 && w !== 'in' && 'init'.startsWith(w)) || (w.length >= 2 && 'create'.startsWith(w));
const MAX_CANDIDATES = 32;
const MAX_PLAIN = 4;
const MAX_PACKAGES = 32;

/** npm init/create <spec> runs create-<name>; scoped @s -> @s/create, @s/n -> @s/create-n. */
function createPackage(spec: string): string {
  const { name, versionSpec } = parsePackageSpec(spec);
  const v = versionSpec ? `@${versionSpec}` : '';
  if (name.startsWith('@')) {
    const [scope, rest] = name.split('/');
    return `${scope}/${rest ? `create-${rest}` : 'create'}${v}`;
  }
  return `create-${name}${v}`;
}

const isKnownPkg = (spec: string) => {
  const { name } = parsePackageSpec(spec);
  return OFFICIAL_SERVERS.has(name) || TRUSTED_COMMUNITY_SERVERS.has(name);
};

/**
 * Every package an npx/npm launch might run. Normally one. When an unknown
 * flag could be swallowing the next arg as its value, the real package is
 * ambiguous and up to four leading positionals that are valid package names
 * come back, so callers can grade all of them. With --package the named
 * packages are the answer and the first positional is only the bin.
 */
// npx.cmd on Windows, full paths and case-insensitive filesystems all run
// the same launcher, so compare the bare lowercase name.
export function launcher(command: unknown): string {
  const name = (typeof command === 'string' ? command : '').split(/[\\/]/).pop()!.replace(/\.(cmd|exe|bat|ps1)$/i, '').toLowerCase();
  // "node .../npm/bin/npx-cli.js" is how some Windows configs start npx.
  return name === 'npx-cli.js' || name === 'npm-cli.js' ? name.slice(0, 3) : name;
}

export function npxPackageCandidates(args: unknown, command?: string): string[] {
  return scanNpx(args, command).all;
}

/**
 * The candidates that can really run: named packages, and positionals up to the
 * first one no unknown option can own. Only these are graded and looked up, so
 * the launched program's own arguments never leave the machine.
 */
export function npxRunCandidates(args: unknown, command?: string): string[] {
  return scanNpx(args, command).run;
}

function scanNpx(args: unknown, command?: string): { all: string[]; run: string[] } {
  const list = (Array.isArray(args) ? args : args && typeof args === 'object' ? Object.values(args) : [])
    .filter((a): a is string => typeof a === 'string');
  const cmd = launcher(command);
  const pkgs: string[] = [];
  const pos: string[] = [];
  let ambiguous = false;
  let sub = cmd !== 'npm';
  let create = false;
  let endOpts = false;
  // The unknown option that may own the next positional, and whether a
  // positional no option can own has been seen.
  let pending: string | null = null;
  // How many of `pos` come before the server's own arguments.
  let leading: number | null = null;
  let plain = 0;
  const take = (word: string) => {
    const after = pending;
    pending = null;
    // A word an unknown option may own is always kept; the rest are capped.
    const full = after === null ? plain >= MAX_PLAIN : pos.length >= MAX_CANDIDATES;
    if (full || !couldBePackage({ word, index: 0, after })) return;
    pos.push(word);
    if (after === null) {
      plain++;
      leading ??= pos.length;
    }
  };
  for (let i = 0; i < list.length; i++) {
    const a = list[i];
    // npx options end at the first positional; anything after it is the
    // server's own args (-p is often a port there), unless a flag we do not
    // know may have eaten the package.
    if (pos.length > 0) {
      // npm exec, unlike npx, still reads --package after the bin
      if (cmd === 'npm' && !create && !endOpts) {
        if (a === '--') { endOpts = true; continue; }
        if (a.startsWith('--package=') || a.startsWith('--no-package=')) { pkgs.push(a.slice(a.indexOf('=') + 1)); continue; }
        if (a.startsWith('-p=')) { pkgs.push(a.slice(3)); continue; }
        if ((a === '--package' || a === '-p' || a === '--no-package') && i + 1 < list.length) { pkgs.push(list[++i]); continue; }
        if (NPX_VALUE_OPTS.has(a) || a === '-c' || a === '--call') { i++; continue; }
        if (!ambiguous) continue;
      }
      if (!ambiguous) { if (cmd === 'npm') continue; break; }
      // The unknown flag may have eaten the first positional, so --package
      // can still be live here. Keep scanning to the end for it; only the
      // positional candidates are capped.
      if (!create && !endOpts) {
        if (a === '--') { endOpts = true; continue; }
        if (a.startsWith('--package=') || a.startsWith('--no-package=')) { pkgs.push(a.slice(a.indexOf('=') + 1)); continue; }
        if (a.startsWith('-p=')) { pkgs.push(a.slice(3)); continue; }
        if ((a === '--package' || a === '-p' || a === '--no-package') && i + 1 < list.length) { pkgs.push(list[++i]); continue; }
      }
      if (a === '-c' || a === '--call' || NPX_VALUE_OPTS.has(a) || /^--@[^:]+:registry$/.test(a)) { i++; pending = null; }
      else if (!a.startsWith('-')) take(a);
      else pending = a.includes('=') || NPX_BOOL_OPTS.has(a) || a.startsWith('--no-') ? null : a;
      continue;
    }
    if (!endOpts && a === '--') endOpts = true;
    else if (!endOpts && a.startsWith('-')) {
      if (a.startsWith('--package=') || a.startsWith('--no-package=')) pkgs.push(a.slice(a.indexOf('=') + 1));
      else if (a.startsWith('-p=')) pkgs.push(a.slice(3));
      else if ((a === '--package' || a === '-p' || a === '--no-package') && i + 1 < list.length) pkgs.push(list[++i]);
      // -c runs a command string, not a package: the AST scanner grades it,
      // and it must never reach a registry lookup.
      else if (a === '-c' || a === '--call') i++;
      else if (a.startsWith('--call=') || a.startsWith('-c=')) continue;
      else if (NPX_VALUE_OPTS.has(a) || /^--@[^:]+:registry$/.test(a)) { i++; pending = null; }
      else if (!a.includes('=') && !NPX_BOOL_OPTS.has(a) && !a.startsWith('--no-')) { ambiguous = true; pending = a; }
      else pending = null;
    } else if (!sub) {
      if (isExecSub(a)) sub = true;
      else if (isCreateSub(a)) sub = create = true;
      else if (NPM_NON_EXEC_SUBS.has(a)) return { all: [], run: [] };
      else if (!ambiguous) { sub = true; take(a); }
      // else: the value of an unknown flag before the subcommand
      else pending = null;
    } else take(a);
  }
  const runs = pos.slice(0, leading ?? pos.length);
  if (pkgs.length > 0) {
    // Risk first, so the cap can only ever drop allowlisted packages.
    const rank = (p: string) => KNOWN_MALICIOUS_PACKAGES.has(parsePackageSpec(p).name) ? 0 : isKnownPkg(p) ? 2 : 1;
    // After an unknown flag the positionals may still be what runs, so keep them.
    const withNamed = (rest: string[]) => [...new Set(ambiguous ? [...pkgs, ...rest.filter(c => !/^\.{0,2}\/|\s/.test(c))] : pkgs)]
      .sort((x, y) => rank(x) - rank(y)).slice(0, MAX_PACKAGES);
    return { all: withNamed(pos), run: withNamed(runs) };
  }
  const graded = (list: string[]) => {
    const cands = create ? list.map(createPackage) : list;
    const valid = ambiguous && cands.length > 1 ? cands.filter(c => validatePackageName(c).valid) : [];
    return valid.length > 0 ? valid : cands;
  };
  return { all: graded(pos), run: graded(runs) };
}

/**
 * The one package the single-package checks grade. With several candidates
 * the riskiest wins: known-malicious, then the first not on an allowlist.
 * scan.ts also grades the others, so a flag value can never hide a package.
 */
export function npxPackageArg(args: unknown, command?: string): string | undefined {
  return pickPackage(npxRunCandidates(args, command));
}

export function pickPackage(cands: string[]): string | undefined {
  if (cands.length <= 1) return cands[0];
  return cands.find(c => KNOWN_MALICIOUS_PACKAGES.has(parsePackageSpec(c).name))
    ?? cands.find(c => !isKnownPkg(c))
    ?? cands[0];
}

/**
 * Splits a package spec (as it appears in `npx <spec>` / `npm exec <spec>`)
 * into its registry name and version specifier. Handles scoped packages
 * (`@scope/name@1.2.3`) by skipping the leading `@` before looking for the
 * version-separating `@`. Returns versionSpec: null for unpinned specs
 * (`pkg`) and for the literal `latest` tag, since both resolve the same way.
 */
export function parsePackageSpec(spec: string): { name: string; versionSpec: string | null } {
  const isScoped = spec.startsWith('@');
  const rest = isScoped ? spec.slice(1) : spec;
  const atIndex = rest.indexOf('@');
  if (atIndex === -1) return { name: spec, versionSpec: null };
  const name = (isScoped ? '@' : '') + rest.slice(0, atIndex);
  const versionSpec = rest.slice(atIndex + 1);
  if (!versionSpec || versionSpec === 'latest') return { name, versionSpec: null };
  return { name, versionSpec };
}

const NPM_PACKAGE_NAME_RE = /^(?:@[a-z0-9-][a-z0-9-._~]*\/)?[a-z0-9][a-z0-9-._~]*$/;

/**
 * Validates an npm registry package name (lowercase, URL-safe, optional
 * @scope/, <=214 chars). Runs the input through parsePackageSpec first so
 * a spec with a pinned version (`pkg@1.2.3`) validates the bare name.
 */
export function validatePackageName(input: string): { valid: true; name: string } | { valid: false; error: string } {
  const { name } = parsePackageSpec(input);
  if (!name || name.length > 214 || !NPM_PACKAGE_NAME_RE.test(name)) {
    return { valid: false, error: `'${input}' is not a valid npm package name.` };
  }
  return { valid: true, name };
}
