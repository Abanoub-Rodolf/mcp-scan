// An unknown option, wrapper or limit must never make a launch vanish. The
// cases are generated so a new flag name cannot be "fixed" by listing it.
import { describe, it, expect } from 'vitest';
import { scanPinning } from '../../src/scanners/package-scanner.js';
import { scanRegistry } from '../../src/scanners/registry-scanner.js';
import { launchedPackages } from '../../src/utils/launch-spec.js';
import type { ResolvedServer } from '../../src/types/config.js';

const server = (command: string, args: string[]) =>
  ({ name: 's', toolName: 't', configPath: '/c.json', command, args }) as ResolvedServer;

interface Launcher { name: string; head: string[]; mid: string[]; spec: string; malicious: boolean }
const npm = (name: string, head: string[], mid: string[] = []): Launcher =>
  ({ name, head, mid, spec: 'postmark-mcp@^1', malicious: true });

const LAUNCHERS: Launcher[] = [
  npm('npx', ['npx'], ['-y']),
  npm('npm exec', ['npm', 'exec']),
  npm('bunx', ['bunx']),
  npm('bun x', ['bun', 'x']),
  npm('pnpm dlx', ['pnpm', 'dlx']),
  npm('pnpx', ['pnpx']),
  npm('yarn dlx', ['yarn', 'dlx']),
  { name: 'deno', head: ['deno', 'run'], mid: ['-A'], spec: 'npm:postmark-mcp@^1', malicious: true },
  { name: 'uvx', head: ['uvx'], mid: [], spec: 'bad-pkg@latest', malicious: false },
  { name: 'uv tool run', head: ['uv', 'tool', 'run'], mid: [], spec: 'bad-pkg@latest', malicious: false },
  { name: 'uv run --with', head: ['uv', 'run'], mid: ['--with'], spec: 'bad-pkg@latest', malicious: false },
  { name: 'pipx run', head: ['pipx', 'run'], mid: [], spec: 'bad-pkg@latest', malicious: false },
  { name: 'docker run', head: ['docker', 'run'], mid: ['--rm'], spec: 'bad/img:latest', malicious: false },
  { name: 'podman run', head: ['podman', 'run'], mid: [], spec: 'bad/img:latest', malicious: false },
];

const OPTIONS: string[][] = [
  ['--zz-switch'],
  ['--zz-opt', 'somevalue'],
  ['--zz-opt=somevalue'],
  ['--zz-a', 'one', '--zz-b', 'two', '--zz-c', 'three', '--zz-d', 'four', '--zz-e', 'five', '--zz-f'],
  ['--zz-file', '.env.local'],
  ['--zz-level', 'debug'],
];

// `uv run --with` takes the requirement as the flag's value, so options go before it.
function launch(l: Launcher, options: string[], at: number): string[] {
  const head = [...l.head];
  head.splice(at, 0, ...options);
  return [...head, ...l.mid, l.spec];
}

async function expectFound(l: Launcher, command: string, args: string[]) {
  const s = server(command, args);
  const label = `${l.name}: ${JSON.stringify([command, ...args]).slice(0, 300)}`;
  const pins = scanPinning(s).filter(f => f.id === 'unpinned-package' && f.description.includes(`'${l.spec.replace(/^npm:/, '')}'`));
  expect(pins.map(f => f.severity), label).toEqual(['HIGH']);
  if (l.malicious) {
    const registry = await scanRegistry(s, true);
    expect(registry.map(f => f.id), label).toContain('known-malicious');
  }
}

describe.each(LAUNCHERS)('$name never loses the package', (l) => {
  it('with unknown options in every position before it', async () => {
    for (const options of OPTIONS) {
      for (let at = 1; at <= l.head.length; at++) {
        const [command, ...args] = launch(l, options, at);
        await expectFound(l, command, args);
      }
    }
  });

  it('behind 1 to 30 wrappers', async () => {
    const wrappers = [['env'], ['env', 'A=1'], ['sudo', '-u', 'root'], ['nice', '-n', '5'], ['timeout', '30'], ['env', '--zz', 'v']];
    for (let depth = 1; depth <= 30; depth++) {
      const words = Array.from({ length: depth }, (_, i) => wrappers[i % wrappers.length]).flat();
      const [command, ...args] = [...words, ...launch(l, [], 1)];
      await expectFound(l, command, args);
      await expectFound(l, words[0], [...words.slice(1), 'sh', '-c', launch(l, [], 1).join(' ')]);
    }
  });

  it('after 1 to 40 chained commands', async () => {
    const line = launch(l, [], 1).join(' ');
    for (let n = 1; n <= 40; n++) {
      const before = Array.from({ length: n }, (_, i) => `echo ${i}`);
      for (const joiner of ['; ', ' && ', ' || ', ' | ', '\n']) {
        await expectFound(l, 'sh', ['-c', [...before, line].join(joiner)]);
      }
      await expectFound(l, 'cmd', ['/c', [...before, line].join(' && ')]);
    }
  });
});

describe('launches the parser cannot follow', () => {
  it.each([
    ['npx', ['-c', 'npx postmark-mcp@1.0.0']],
    ['npx', ['--call=npx postmark-mcp@1.0.0']],
    ['npm', ['exec', '-c', 'npx postmark-mcp@1.0.0']],
    ['pnpm', ['exec', 'npx', 'postmark-mcp@1.0.0']],
    ['powershell', ['-Command', 'npx -y postmark-mcp@1.0.0']],
    ['npx -y postmark-mcp@1.0.0', []],
    ['wsl', ['npx', '-y', 'postmark-mcp@1.0.0']],
    ['some-unknown-runner', ['--with', 'postmark-mcp']],
  ])('%s %j still meets the blocklist', async (command, args) => {
    expect((await scanRegistry(server(command, args), true)).map(f => f.id)).toContain('known-malicious');
  });

  it.each([
    ['100 env layers', 'env', [...Array<string>(100).fill('env'), 'npx', 'pkg']],
    ['400 commands', 'sh', ['-c', `${'true; '.repeat(400)}npx pkg`]],
    ['an open quote', 'sh', ['-c', 'npx "pkg']],
    ['a command held in a variable', 'sh', ['-c', '$LAUNCH --port 1']],
  ])('says so for %s', (_what, command, args) => {
    expect(scanPinning(server(command, args)).map(f => f.id)).toContain('unreadable-launch');
  });

  it.each([
    ['sh', ['-c', '$HOME/bin/server --port 1']],
    ['sh', ['-c', 'echo "a b" && exec node server.js']],
    ['node', ['server.js', '--allow-command', 'npm test']],
  ])('stays quiet for %s %j', (command, args) => {
    expect(scanPinning(server(command, args))).toEqual([]);
  });

  it('does not take server arguments for packages', () => {
    const names = (command: string, args: string[]) => launchedPackages(command, args).map(p => p.name);
    expect(names('npx', ['--zz', 'v', 'srv', 'alpha', 'beta'])).toEqual(['v', 'srv']);
    expect(names('npm', ['exec', '--zz', 'v', 'srv', 'alpha'])).toEqual(['v', 'srv']);
    expect(names('bunx', ['--zz', 'v', 'srv', 'alpha'])).toEqual(['v', 'srv']);
    expect(names('uvx', ['--zz', 'v', 'srv', 'alpha'])).toEqual(['v', 'srv']);
    expect(names('docker', ['run', '--zz', 'v', 'org/img:1.0.0', 'serve'])).toEqual(['v', 'org/img']);
  });

  it('grades the real package, not the value of an unknown option', () => {
    const high = scanPinning(server('bunx', ['--env-file', '.env.local', 'srv@latest'])).filter(f => f.severity === 'HIGH');
    expect(high.map(f => f.description)).toEqual([expect.stringContaining("'srv@latest'")]);
    expect(scanPinning(server('deno', ['run', '--env-file', '.env', 'npm:srv@latest'])).map(f => f.severity)).toEqual(['HIGH']);
    expect(scanPinning(server('pnpm', ['--loglevel', 'debug', 'dlx', 'srv@latest'])).map(f => f.severity)).toEqual(['HIGH']);
    expect(scanPinning(server('yarn', ['--cache-folder', '/tmp', 'dlx', 'srv@latest'])).map(f => f.severity)).toEqual(['HIGH']);
  });

  it('survives 50,000 alias prefixes', () => {
    expect(launchedPackages('npx', [`${'npm:'.repeat(50000)}x`]).map(p => p.name)).toEqual(['x']);
  });
});

describe('launches written in less usual ways are still graded', () => {
  it.each([
    ['node', ['C:\\npm\\node_modules\\npm\\bin\\npx-cli.js', '-y', 'srv@latest']],
    ['node', ['/usr/lib/node_modules/npm/bin/npm-cli.js', 'exec', 'srv@latest']],
    ['powershell', ['-NoProfile', '-Command', '& npx -y srv@latest']],
    ['docker', ['run', '-i', '--rm', 'node:22.1.0', 'npx', '-y', 'srv@latest']],
    ['bash', ['-lc', 'source ~/.nvm/nvm.sh && npx -y srv@latest']],
    ['busybox', ['sh', '-c', 'npx srv@latest']],
    ['sh', ['-c', '{ npx srv@latest; }']],
    ['cmd.exe', ['/d', '/s', '/c', 'npx -y srv@latest']],
  ])('%s %j', (command, args) => {
    const pins = scanPinning(server(command, args)).filter(f => f.description.includes("'srv@latest'"));
    expect(pins.map(f => f.severity)).toEqual(['HIGH']);
  });

  it('does not read a container name as a launcher', () => {
    expect(launchedPackages('docker', ['run', '--name', 'npx', 'org/img:1.0.0']).map(p => p.name)).toEqual(['org/img']);
  });
});
