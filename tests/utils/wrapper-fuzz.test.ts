// Lists of examples kept missing one more spelling, so this builds them:
// random wrappers and options around one unpinned package, and every header
// form around one secret. Same seed, same cases, on every run.
import { it, expect } from 'vitest';
import { unwrapLaunch, launchedPackages } from '../../src/utils/launch-spec.js';
import { maskText, secretsIn } from '../../src/utils/mask.js';
import type { ResolvedServer } from '../../src/types/config.js';

let seed = 7;
const below = (n: number) => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) % n;
};
const pick = <T>(from: T[]): T => from[below(from.length)];
const some = (from: string[][], most: number) => Array.from({ length: below(most + 1) }, () => pick(from)).flat();
const quote = (args: string[]) => args.map(a => (/[\s"'$&|;]/.test(a) ? `'${a.replace(/'/g, `'\\''`)}'` : a)).join(' ');

const SHELL_OPTIONS = [['-l'], ['-x'], ['-e'], ['-i'], ['+x'], ['-o', 'pipefail'], ['--login'], ['--norc'], ['--rcfile', '/x'], ['--posix'], ['-O', 'extglob']];
const ENV_OPTIONS = [['-i'], ['-u', 'X'], ['-uX'], ['--unset=X'], ['-C', '/x'], ['--chdir=/x'], ['A=b'], ['-v'], ['-0'], ['--ignore-environment']];
const DOCKER_OPTIONS = [['-i'], ['--rm'], ['-it'], ['-e', 'A=b'], ['--name', 'npx'], ['-v', '/srv/a:/b'], ['--network=host'], ['--init']];
const IMAGE = 'node:20@sha256:' + 'a'.repeat(64);

// Each takes a command as words and returns a longer one that runs it.
const WRAPPERS: Array<(words: string[]) => string[]> = [
  w => [pick(['sh', 'bash', 'zsh', '/bin/dash', 'ksh']), ...some(SHELL_OPTIONS, 2), pick(['-c', '-lc', '-ce', '-xec']), ...some(SHELL_OPTIONS, 2), quote(w)],
  w => ['fish', pick(['-c', '-C', '--command', '--init-command']), quote(w)],
  w => ['bash', '-c', 'exec "$@"', 'bash', ...w],
  w => [pick(['env', '/usr/bin/env']), ...some(ENV_OPTIONS, 3), ...w],
  w => pick([['env', '-S', quote(w)], ['env', '-S' + quote(w)], ['env', '-iS', quote(w)], ['env', '--split-string=' + quote(w)]]),
  w => [pick(['sudo', 'nohup', 'time', 'nice', 'setsid', 'exec', 'command', 'caffeinate', 'tini']), ...w],
  w => [pick(['timeout', 'flock']), '10', ...w],
  w => pick([['su', '-c', quote(w)], ['su', '-c' + quote(w)], ['su', '--command=' + quote(w)], ['script', '-q', '-c', quote(w)]]),
  w => ['docker', 'run', ...some(DOCKER_OPTIONS, 3), IMAGE, ...w],
  w => [pick(['pnpm', 'yarn']), 'exec', ...w],
  w => ['su', '-s', '/bin/sh', 'mcp', '-c', quote(w)],
  w => ['ssh', '-i', '/k', 'host', `cd /srv && A=1 ${quote(w)}`],
];

const wrapped = (packages: string[][]): string[] => {
  let words = pick(packages);
  for (let depth = 1 + below(3); depth > 0; depth--) words = pick(WRAPPERS)(words);
  return words;
};
const shortest = (found: string[][]) => found.map(w => JSON.stringify(w)).sort((a, b) => a.length - b.length).slice(0, 10);

it('follows or reports 20,000 random wrappings of an unpinned package', () => {
  const packages = [['npx', '-y', 'evil@latest'], ['uvx', 'evil@latest'], ['bunx', 'evil@latest'], ['npm', 'exec', 'evil@latest'],
    ['bunx', '--env-file', '.env', 'evil@latest'], ['uvx', '--env-file', '.env', '--python', '3.12', 'evil@latest'], ['pnpm', '--dir', '/x', 'dlx', 'evil@latest']];
  const silent = Array.from({ length: 20000 }, () => wrapped(packages)).filter(([command, ...args]) =>
    !launchedPackages(command, args).some(p => p.spec === 'evil@latest') && unwrapLaunch(command, args).unreadable.length === 0);
  expect(shortest(silent)).toEqual([]);
});

it('reads 20,000 random wrappings of a pinned package without a complaint', () => {
  const packages = [['npx', '-y', 'a@1.0.0'], ['uvx', 'a==1.0.0'], ['node', 's.js']];
  const noisy = Array.from({ length: 20000 }, () => wrapped(packages))
    // fish alone has an option that runs a second line; it is reported, not followed.
    .filter(words => !/-C|--init-command/.test(words.join(' ')))
    .filter(([command, ...args]) => unwrapLaunch(command, args).unreadable.length > 0);
  expect(shortest(noisy)).toEqual([]);
});

const SCHEMES = ['', 'Bot ', 'SSWS ', 'Bearer ', 'Token ', 'Key ', 'Basic ', 'GoogleLogin auth=', 'AWS4-HMAC-SHA256 Credential=', 'token=', 'Digest username="bob", response='];
const PLACES: Array<(h: string) => string[]> = [
  h => ['--header', h], h => ['-H', h], h => ['-H' + h], h => ['--header=' + h],
  h => ['-c', `curl -H "${h.replace(/"/g, '\\"')}" https://h.example`], h => ['-c', `curl --header='${h}' https://h.example`],
  h => [JSON.stringify({ headers: { [h.split(':')[0]]: h.replace(/^[^:]*:\s*/, '') } })],
];

it('masks a secret in every header form', () => {
  const shown: string[] = [];
  for (const name of ['Authorization', 'X-Api-Key', 'Proxy-Authorization', 'X-Auth-Token', 'api-key'])
    for (const gap of [': ', ':', ':  ']) for (const scheme of SCHEMES) for (const place of PLACES) {
      const args = place(name + gap + scheme + 'huntertwo');
      const server = { name: 's', toolName: 't', configPath: '/c', command: 'sh', args } as ResolvedServer;
      if (maskText(JSON.stringify(args), secretsIn(server)).includes('huntertwo')) shown.push(args.join(' '));
    }
  expect(shown).toEqual([]);
});
