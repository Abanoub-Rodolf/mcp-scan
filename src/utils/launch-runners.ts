// Argument shapes of the Python runners and of docker/podman run.
import type { LaunchedPackage } from './launch-spec.js';

const UV_VALUE = new Set([
  '--python', '-p', '--directory', '--project', '--index', '--index-url', '--extra-index-url', '--default-index',
  '--find-links', '-f', '--cache-dir', '--config-file', '--env-file', '--constraint', '--constraints', '-c', '--with-requirements',
  '--with-editable', '--override', '--overrides', '--color', '--link-mode', '--resolution', '--prerelease', '--exclude-newer',
  '--keyring-provider', '--index-strategy', '--upgrade-package', '-P', '--reinstall-package', '--refresh-package', '--extra',
  '--group', '--package', '--build-constraints', '--no-binary-package', '--no-build-package', '--allow-insecure-host',
]);
const PIPX_VALUE = new Set(['--python', '--pip-args', '--index-url', '-i', '--backend', '--suffix']);

// "mcp[cli,ws]" is one requirement: only split on commas outside brackets.
const splitWith = (v: string) => v.split(/,(?![^[]*\])(?=\s*[A-Za-z])/).map(s => s.trim()).filter(Boolean);

/** Requirement strings a uvx, uv or pipx launch installs from an index or URL. */
export function pypiRuns(tool: 'uvx' | 'uv' | 'pipx', args: string[]): string[] {
  let mode: 'tool' | 'script' | null = tool === 'uvx' ? 'tool' : null;
  const withs: string[] = [];
  let from: string | null = null;
  let positional: string | null = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const eq = a.startsWith('--') ? a.indexOf('=') : -1;
    const flag = eq > 0 ? a.slice(0, eq) : a;
    const value = () => (eq > 0 ? a.slice(eq + 1) : args[++i]);
    if (flag === '--from' || flag === '--spec') from = value() ?? null;
    else if (flag === '--with' || flag === '-w') withs.push(...splitWith(value() ?? ''));
    else if ((tool === 'pipx' ? PIPX_VALUE : UV_VALUE).has(flag)) value();
    else if (a.startsWith('-')) continue;
    else if (mode === null) {
      if (a === 'run') mode = tool === 'pipx' ? 'tool' : 'script';
      else if (tool === 'uv' && a === 'tool' && (args[i + 1] === 'run' || args[i + 1] === 'uvx')) { mode = 'tool'; i++; }
      else if (tool === 'uv' && a !== 'tool') return [];
    } else {
      positional = a;
      break;
    }
  }
  if (mode === null) return [];
  // In script mode the positional is a file or an installed command, not a package.
  const main = from ?? (mode === 'tool' ? positional : null);
  return [...(main ? [main] : []), ...withs];
}

// docker run flags that take no value; any other flag without "=" takes one.
const DOCKER_BOOL = new Set([
  '--interactive', '--tty', '--detach', '--rm', '--init', '--privileged', '--read-only', '--publish-all',
  '--no-healthcheck', '--oom-kill-disable', '--sig-proxy', '--quiet', '--replace', '--rmi', '--help',
]);
const DOCKER_SHORT_BOOL = new Set(['i', 't', 'd', 'P', 'q']);
const DOCKER_GLOBAL_VALUE = new Set(['--context', '-c', '--host', '-H', '--config', '--log-level', '-l', '--connection', '--url']);

function takesNext(flag: string): boolean {
  if (flag.startsWith('--')) return !flag.includes('=') && !DOCKER_BOOL.has(flag);
  // -it is two booleans; in -ev the value flag is last and takes the next arg.
  const letters = flag.slice(1);
  const first = [...letters].findIndex(c => !DOCKER_SHORT_BOOL.has(c));
  return first >= 0 && first === letters.length - 1;
}

export function dockerImages(args: string[]): LaunchedPackage[] {
  let i = 0;
  while (i < args.length && args[i].startsWith('-')) i += DOCKER_GLOBAL_VALUE.has(args[i]) ? 2 : 1;
  if (args[i] === 'container') i++;
  if (args[i] !== 'run' && args[i] !== 'create') return [];
  for (i++; i < args.length && args[i].startsWith('-') && args[i] !== '--'; i++) if (takesNext(args[i])) i++;
  if (args[i] === '--') i++;
  const spec = args[i]?.replace(/^docker:\/\//, '');
  if (!spec || spec.startsWith('$')) return [];
  const digestAt = spec.indexOf('@');
  const ref = digestAt < 0 ? spec : spec.slice(0, digestAt);
  const colon = ref.lastIndexOf(':');
  const tagged = colon > ref.lastIndexOf('/');
  const name = tagged ? ref.slice(0, colon) : ref;
  const version = digestAt >= 0 ? spec.slice(digestAt + 1) : tagged ? ref.slice(colon + 1) : null;
  return [{ ecosystem: 'oci', name, version, spec }];
}
