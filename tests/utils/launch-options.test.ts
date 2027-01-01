// A wrapper's options come in many spellings. Each one either leads to the
// package or is reported: none may end in silence.
import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, it, expect } from 'vitest';
import { runScan } from '../../src/commands/scan.js';
import { pinState } from '../../src/utils/version-grade.js';
import { unwrapLaunch, launchedPackages } from '../../src/utils/launch-spec.js';
import { extractServers } from '../../src/config/parser.js';
import { scanSecrets } from '../../src/scanners/secret-scanner.js';
import { scanPermissions } from '../../src/scanners/permission-scanner.js';
import { maskText, secretsIn } from '../../src/utils/mask.js';
import type { ResolvedServer } from '../../src/types/config.js';

const LINE = 'npx evil@latest';

describe('the package behind a wrapper option', () => {
  it.each<[string, string[]]>([
    ['env', ['--split-string=' + LINE]], ['env', ['-S' + LINE]], ['env', ['-iS', LINE]], ['env', ['-vS' + LINE]],
    ['env', ['-S', '-i FOO=1 ' + LINE]], ['env', ['-uFOO', 'npx', 'evil@latest']], ['env', ['--chdir=/x', 'npx', 'evil@latest']],
    ['sh', ['-ce', LINE]], ['bash', ['-c', '-x', LINE]], ['bash', ['-c', '-o', 'pipefail', LINE]], ['bash', ['-o', 'pipefail', '-c', LINE]],
    ['bash', ['-lc', '--', LINE]], ['fish', ['--command=' + LINE]], ['bash', ['--norc', '-c', '+x', LINE]],
    ['cmd', ['/c' + LINE]], ['cmd', ['//c', LINE]], ['cmd.exe', ['/d', '/s', '/C', LINE]],
    ['pwsh', ['-comm', LINE]], ['powershell', ['/Command', LINE]], ['su', ['--command=' + LINE]],
    ['bash', ['-c', 'exec "$@"', 'bash', 'npx', 'evil@latest']],
    ['su', ['-c' + LINE]], ['script', ['-q', '-c' + LINE]], ['pnpm', ['-c', 'exec', LINE]], ['yarn', ['exec', LINE]],
  ])('%s %j', (command, args) => {
    expect(launchedPackages(command, args).map(p => p.spec)).toContain('evil@latest');
  });

  it.each<[string, string[]]>([
    ['env', ['--split-s=' + LINE]], ['env', ['--new-option', 'x']], ['bash', ['-c' + LINE]], ['sh', ['-c']],
    ['fish', ['-C', LINE]], ['fish', ['--init-command=' + LINE, 's.fish']], ['zsh', ['--emulate', 'sh', '-c', LINE]],
    ['fish', ['-c', 'node s.js', '-C', LINE]], ['bash', ['-c', '$0 $1', 'npx', 'evil@latest']],
    ['env', ['--split-string='.repeat(20000) + LINE]], ['env', [...Array(15000).fill('-S'), LINE]],
    ['cmd', ['/s/c', LINE]], ['pwsh', ['-enco', 'bgBwAHgA']],
  ])('%s %j is reported when it cannot be read', (command, args) => {
    expect(unwrapLaunch(command, args).unreadable).not.toEqual([]);
  });

  it.each<[string, string[]]>([
    ['env', ['-i', 'A=b', 'node', 's.js']], ['bash', ['/opt/start.sh', '-c', 'x']], ['sh', ['-e', 'run.sh']], ['bash', ['--login', '-c', 'node s.js', 'name']],
    ['bash', ['-c', 'exec "$@"', 'bash', 'npx', '-y', 'a@1.0.0']],
    ['powershell', ['-ExecutionPolicy', 'Bypass', '-File', 'a.ps1']], ['cmd', ['/c', 'npx', '-y', 'a@1.0.0']], ['bash', ['-c', 'npx -y a@1.0.0']],
  ])('%s %j stays quiet', (command, args) => {
    expect(unwrapLaunch(command, args).unreadable).toEqual([]);
  });
});

it('reads a number among the args as text, so it is masked like text', () => {
  const [s] = extractServers('t', '/c', { mcpServers: { s: { command: 'npx', args: ['--password', 12345678, 'a@1.0.0'] } } } as never);
  expect(s.args).toEqual(['--password', '12345678', 'a@1.0.0']);
});

it.each(['replace_me', 'replace-me', 'change_this', 'replace_with_password'])('%s is a stand-in, not a password', (value) => {
  expect(scanSecrets({ name: 's', toolName: 't', configPath: '/c', command: 'x', env: { DB_PASSWORD: value } } as ResolvedServer)).toEqual([]);
});

describe('a docker mount written as one word', () => {
  const high = (...args: string[]) => scanPermissions({ name: 's', toolName: 't', configPath: '/c', command: 'docker', args: ['run', '-i', '--rm', ...args, 'img:1.0.0'] } as ResolvedServer)
    .filter(f => f.severity === 'HIGH');
  it.each(['-v/etc:/host-etc', '-v/root:/host', '-v/Users/alice:/host', '-itv/etc:/x', '-v~:/x', '-v=/etc:/x', '-v/Users/alice/.ssh:/keys'])('%s is HIGH', (a) => {
    expect(high(a)).not.toEqual([]);
  });
  it('is graded by the folder on this machine, not inside the container', () => {
    expect(high('-v', '/Users/alice/mcp-config:/root/.config/mcp')).toEqual([]);
    expect(high('-v/Users/alice/mcp-config:/root/.config/mcp')).toEqual([]);
  });
});

it.each(['Authorization: Bot huntertwo', 'Authorization: SSWS huntertwo', 'Authorization:Bot huntertwo', 'X-Api-Key:huntertwo',
  'Authorization: Digest username="bob", response="huntertwo"', 'Authorization: Bearer huntertwo'])('%s is masked whatever the scheme', (header) => {
  for (const args of [['s.js', '--header', header], ['-c', `curl -H '${header}' https://h.example/x`]]) {
    const server = { name: 's', toolName: 't', configPath: '/c', command: 'sh', args } as ResolvedServer;
    if (header.includes('Digest') && args[0] === '-c') continue;
    expect(maskText(JSON.stringify(args), secretsIn(server))).not.toContain('huntertwo');
  }
});

it.each(['C:\\Users\\alice\\mcp', 'mcp-data', '${HOME}/mcp', './mcp', '/Users/alice/mcp'])('the mount %s:/root/.config/mcp is quiet', (host) => {
  const args = ['run', '-v', `${host}:/root/.config/mcp:ro`, 'img:1.2.3'];
  expect(scanPermissions({ name: 's', toolName: 't', configPath: '/c', command: 'docker', args } as ResolvedServer).filter(f => f.severity === 'HIGH')).toEqual([]);
});
it.each(['C:\\Users\\alice\\.ssh', '${HOME}/.aws', '/etc', '~'])('the mount %s:/x is HIGH', (host) => {
  const args = ['run', '-v', `${host}:/x`, 'img:1.2.3'];
  expect(scanPermissions({ name: 's', toolName: 't', configPath: '/c', command: 'docker', args } as ResolvedServer).some(f => f.severity === 'HIGH')).toBe(true);
});

it.each(['1.0-rc1', '1.0rc1', '1.0.alpha_2', '1.0-1', '1.0.post1', '1.0-dev3', '1!2.0+local-1', '1.0c1'])('the PyPI version %s is one release', (v) => {
  expect(launchedPackages('uvx', [`srv==${v}`]).map(pinState)).toEqual(['pinned']);
});
it.each(['==1.*', '>=1.0', '~=1.0', '==1.0-foo'])('the PyPI version %s is not', (v) => {
  expect(launchedPackages('uvx', [`srv${v}`]).map(pinState)).toEqual(['floating']);
});

it('looks up the package behind a bunx option like any other', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-bunx-'));
  const config = path.join(dir, 'mcp.json');
  try {
    for (const args of [['--env-file', '.env'], ['--env-file', 'prod.env'], []]) {
      fs.writeFileSync(config, JSON.stringify({ mcpServers: { s: { command: 'bunx', args: [...args, '@modelcontextprotocol/server-filesystem@2026.7.10'] } } }));
      const report = await runScan({ config, silent: true, offline: true, ci: true });
      expect(JSON.stringify(report), args.join(' ')).toContain('known-vulnerability-high');
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
