// Argument shapes of the Python runners and of docker/podman run.
import type { LaunchedPackage } from './launch-spec.js';
import { couldBePackage, pendingFlag, positionals, type Flags, type Positional } from './arg-walk.js';

const words = (s: string) => new Set(s.split(' '));

const UV: Flags = {
  value: words('--python -p --directory --project --index --index-url --extra-index-url --default-index'
    + ' --find-links -f --cache-dir --config-file --env-file --constraint --constraints -c --with-requirements'
    + ' --with-editable --override --overrides --color --link-mode --resolution --prerelease --exclude-newer'
    + ' --keyring-provider --index-strategy --upgrade-package -P --reinstall-package --refresh-package --extra'
    + ' --group --package --build-constraints --no-binary-package --no-build-package --allow-insecure-host'),
  bool: f => words('--quiet -q --verbose -v --offline --isolated --no-cache -n --refresh --upgrade -U --reinstall'
    + ' --no-config --native-tls --no-progress --compile-bytecode --no-build --no-binary --no-index --managed-python'
    + ' --no-managed-python --no-python-downloads --locked --frozen --no-sync --all-extras --no-project').has(f),
};
const PIPX: Flags = {
  value: words('--python --pip-args --index-url -i --backend --suffix'),
  bool: f => words('--quiet -q --verbose -v --no-cache --system-site-packages --pypackages --no-path-ambiguity -e --editable').has(f),
};

// "mcp[cli,ws]" is one requirement: only split on commas outside brackets.
// One pass, so a value made of a million commas costs a million steps.
function splitWith(v: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i <= v.length; i++) {
    const c = v[i];
    if (c === '[') depth++;
    else if (c === ']') depth--;
    else if (i === v.length || (c === ',' && depth <= 0)) {
      const part = v.slice(start, i).trim();
      // ">=1,<2" continues the requirement before it.
      if (/^[A-Za-z]/.test(part) || out.length === 0) out.push(part);
      else out[out.length - 1] += `,${part}`;
      start = i + 1;
    }
  }
  return out.filter(Boolean);
}

/** Requirement strings a uvx, uv or pipx launch installs from an index or URL. */
export function pypiRuns(tool: 'uvx' | 'uv' | 'pipx', args: string[]): string[] {
  const flags = tool === 'pipx' ? PIPX : UV;
  let mode: 'tool' | 'script' | null = tool === 'uvx' ? 'tool' : null;
  let uvTool = false;
  const withs: string[] = [];
  let from: string | null = null;
  const found: Positional[] = [];
  let after: string | null = null;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const eq = a.startsWith('--') ? a.indexOf('=') : -1;
    const flag = eq > 0 ? a.slice(0, eq) : a;
    const value = () => (eq > 0 ? a.slice(eq + 1) : args[++i]);
    if (flag === '--from' || flag === '--spec') { from = value() ?? null; after = null; }
    else if (flag === '--with' || flag === '-w') { for (const w of splitWith(value() ?? '')) withs.push(w); after = null; }
    else if (flags.value.has(flag)) { value(); after = null; }
    else if (a.startsWith('-')) after = pendingFlag(a, flags);
    else if (mode === null && (a === 'run' || (uvTool && a === 'uvx'))) { mode = tool === 'pipx' || uvTool ? 'tool' : 'script'; after = null; }
    else if (mode === null && tool === 'uv' && a === 'tool') { uvTool = true; after = null; }
    else if (after !== null) {
      // Maybe the value of that option: keep it and keep looking.
      if (mode !== null) found.push({ word: a, index: i, after });
      after = null;
    } else if (mode === null) {
      if (tool === 'uv') return [];
    } else {
      found.push({ word: a, index: i, after: null });
      break;
    }
  }
  if (mode === null) return [];
  // In script mode the positional is a file or an installed command, not a package.
  const main = from !== null ? [from] : mode === 'tool' ? found.filter(couldBePackage).map(p => p.word) : [];
  return [...main, ...withs];
}

const DOCKER_RUN: Flags = {
  value: words('-a --attach --add-host --annotation --blkio-weight --cap-add --cap-drop --cgroup-parent --cgroupns'
    + ' --cidfile --cpu-period --cpu-quota --cpu-shares -c --cpus --cpuset-cpus --cpuset-mems --device --dns'
    + ' --dns-option --dns-search --domainname --entrypoint -e --env --env-file --expose --gpus --group-add'
    + ' --health-cmd --health-interval --health-retries --health-timeout -h --hostname --ip --ip6 --ipc --isolation'
    + ' -l --label --label-file --link --log-driver --log-opt --mac-address -m --memory --memory-reservation'
    + ' --memory-swap --mount --name --network --net --network-alias --oom-score-adj --pid --pids-limit --platform'
    + ' -p --publish --pull --restart --runtime --security-opt --shm-size --stop-signal --stop-timeout --storage-opt'
    + ' --sysctl --tmpfs --ulimit -u --user --userns --uts -v --volume --volume-driver --volumes-from -w --workdir'
    + ' --secret --authfile --pod --replace-ready --timeout --tz --umask'),
  bool: f => words('--interactive --tty --detach --rm --init --privileged --read-only --publish-all'
    + ' --no-healthcheck --oom-kill-disable --sig-proxy --quiet --replace --rmi --help').has(f)
    // -it is two booleans; -v/a:/b and -eX=1 carry their value.
    || /^-[itdPq]+$/.test(f) || (f.length > 2 && !f.startsWith('--') && DOCKER_RUN.value.has(f.slice(0, 2))),
};
const DOCKER_GLOBAL: Flags = {
  value: words('--context -c --host -H --config --log-level -l --connection --url'),
  bool: f => words('--tls --tlsverify --debug -D --remote').has(f),
};
const IMAGE = /^(?:docker:\/\/)?[a-z0-9][\w.-]*(?::\d+)?(?:\/[a-z0-9._-]+)*(?::[\w.-]+)?(?:@[a-z0-9]+:[a-fA-F0-9]+)?$/;

// -itv and -itp: booleans first, and the value flag at the end takes the next argument.
export function splitBundle(arg: string): string[] {
  const m = /^-([itdPq]+)([a-z])$/.exec(arg);
  return m && DOCKER_RUN.value.has(`-${m[2]}`) ? [`-${m[1]}`, `-${m[2]}`] : [arg];
}

function image(spec: string): LaunchedPackage {
  const digestAt = spec.indexOf('@');
  const ref = digestAt < 0 ? spec : spec.slice(0, digestAt);
  const colon = ref.lastIndexOf(':');
  const tagged = colon > ref.lastIndexOf('/');
  const name = tagged ? ref.slice(0, colon) : ref;
  const version = digestAt >= 0 ? spec.slice(digestAt + 1) : tagged ? ref.slice(colon + 1) : null;
  return { ecosystem: 'oci', name, version, spec };
}

// Where "run" or "create" stands, or undefined when the line has neither.
function runVerb(args: string[]): number | undefined {
  const sub = positionals(args, DOCKER_GLOBAL).flatMap(p => (p.word === 'container' ? [] : [p]));
  const run = sub.find(p => p.word === 'run' || p.word === 'create')?.index;
  if (run !== undefined) return run;
  // "docker container run" puts the verb one step further.
  const container = args.indexOf('container');
  return container >= 0 && (args[container + 1] === 'run' || args[container + 1] === 'create') ? container + 1 : undefined;
}

const canBeImage = (p: Positional) => couldBePackage(p) && (p.after === null || IMAGE.test(p.word));

/** What runs inside the container: --entrypoint, and the words after the image. */
export function dockerCommand(argv: string[]): { entrypoint: string | null; rest: string[] } | null {
  const args = argv.flatMap(splitBundle);
  const run = runVerb(args);
  if (run === undefined) return null;
  const image = positionals(args, DOCKER_RUN, run + 1).find(canBeImage);
  if (!image) return null;
  const options = args.slice(run + 1, image.index);
  const at = options.findIndex(a => a === '--entrypoint' || a.startsWith('--entrypoint='));
  const entrypoint = at < 0 ? null : options[at] === '--entrypoint' ? options[at + 1] ?? null : options[at].slice('--entrypoint='.length);
  const rest = args.slice(image.index + 1);
  return { entrypoint, rest: rest[0] === '--' ? rest.slice(1) : rest };
}

export function dockerImages(argv: string[]): LaunchedPackage[] {
  const args = argv.flatMap(splitBundle);
  const run = runVerb(args);
  if (run === undefined) return [];
  return positionals(args, DOCKER_RUN, run + 1)
    .filter(p => canBeImage(p) && !p.word.startsWith('$'))
    .map(p => image(p.word.replace(/^docker:\/\//, '')));
}
