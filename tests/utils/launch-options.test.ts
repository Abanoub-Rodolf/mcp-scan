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

const graded = (command: string, args?: string[]) => scanPermissions({ name: 's', toolName: 't', configPath: '/c', command, args } as ResolvedServer).map(f => f.severity);
it.each<[string, string[]?]>([
  ['docker', ['run', '--rm', '-v', '/Users/alice/config:/etc/mcp', 'mcp/fs:1.0.0', '/etc/mcp/config.json']],
  ['docker', ['run', 'mcp/fs:1.0.0', '/root']], ['docker', ['run', '-v', '/etc/data', 'mcp/fs:1.0.0']],
  ['docker', ['run', '-w', '/usr/src/app', 'mcp/fs:1.0.0']], ['docker', ['run', '-e', 'CONF=/root/.config/x', 'mcp/fs:1.0.0']],
  ['docker run --rm -v /Users/alice/mcp:/root/.config/mcp mcp/fs:1.0.0'],
])('a path inside the container is not graded: %s %j', (command, args) => {
  expect(graded(command, args)).toEqual([]);
});
it.each<[string, string[]?]>([
  ['docker run --rm -v /Users/alice/.ssh:/keys mcp/fs:1.0.0'], ['docker', ['run', '-vC:\\Users\\alice\\.ssh:/keys', 'mcp/fs:1.0.0']],
  ['sudo', ['docker', 'run', '-v', '/etc:/x', 'mcp/fs:1.0.0']], ['sh', ['-c', 'docker run --volume=/Users/alice:/x mcp/fs:1.0.0']],
  ['podman', ['run', '--mount', 'type=bind,src=/home/bob/.aws,dst=/x', 'mcp/fs:1.0.0']], ['docker', ['run', '-v', '${HOME:-/root}/.ssh:/x', 'mcp/fs:1.0.0']],
  ['docker run --privileged mcp/fs:1.0.0'], ['docker', ['run', '-v', '/:/host', 'mcp/fs:1.0.0']],
])('a folder of this machine is graded: %s %j', (command, args) => {
  expect(graded(command, args)).toEqual(['HIGH']);
});

it.each<[string, string[]]>([
  ['powershell', ['-NoProfile', '-Command']], ['pwsh', ['-c']], ['fish', ['-c']], ['ksh', ['-c']], ['bash', ['-c']], ['sudo', ['bash', '-c']],
])('a key in a %s line is found', (command, args) => {
  const line = "curl -H 'X-Api-Key: aB3xY9zQ' https://api.example.com";
  expect(scanSecrets({ name: 's', toolName: 't', configPath: '/c', command, args: [...args, line] } as ResolvedServer).map(f => f.id)).toContain('exposed-secret');
});

it.each(['Pass#word', "Pa'ss?word", 'Pa/ss/word', 'P@ss@word', 'P@ss/word', 'Pa/s@s/word', 'P?a@s#s/@word', 'Password1'])('the password %s in a database address is masked', (password) => {
  const url = `postgres://u:${password}@db.example.com/x`;
  for (const at of [{ args: ['server.js', url] }, { url }, { headers: { X: url } }, { args: ['-c', `psql '${url}' -c 1`] }]) {
    const out = maskText(JSON.stringify(at), secretsIn({ name: 's', toolName: 't', configPath: '/c', command: 'node', ...at } as never));
    expect(out).not.toContain(password.slice(-4));
    expect(out).toContain('db.example.com');
  }
});
it('random passwords full of address characters are masked', () => {
  const signs = "aB3xQz9@/?#:'%&=!$+~^*(";
  let seed = 7;
  const next = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
  for (let n = 0; n < 5000; n++) {
    const password = `p${Array.from({ length: 5 + next(10) }, () => signs[next(signs.length)]).join('')}w7Kq`;
    const server = { name: 's', toolName: 't', configPath: '/c', url: `https://u:${password}@db.example.com/x` } as ResolvedServer;
    const shown = maskText(server.url!, secretsIn(server));
    expect(shown, password).toMatch(/^https:\/\/u:\[redacted\]/);
    expect(shown, password).not.toContain('w7Kq');
  }
});

it.each(['http://localhost:8080/pkg/@scope/x', 'http://[::1]:8080/@scope/x', 'https://example.com/a:b@c', 'https://example.com/@scope/x'])('no password in %s', (url) => {
  expect(maskText(url)).toBe(url);
});

it.each<[string, string[]]>([
  ['powershell', ['-NoProfile', '-Command', "$env:DB_PASSWORD='huntertwo'; node server.js"]],
  ['pwsh', ['-c', "$env:DB_PASSWORD = 'huntertwo'; node server.js"]],
  ['pwsh', ['-c', "$env:DB_PASSWORD ='huntertwo'; node server.js"]],
  ['fish', ['-c', 'set -gx DB_PASSWORD huntertwo; node server.js']],
  ['fish', ['-c', 'set -g -x DB_PASSWORD huntertwo; node server.js']],
  ['tcsh', ['-c', 'setenv DB_PASSWORD huntertwo; node server.js']],
  ['cmd', ['/c', 'set DB_PASSWORD=huntertwo&& node server.js']],
  ['bash', ['-c', 'export DB_PASSWORD=huntertwo; node server.js']],
])('a password assigned in a %s line is found and masked: %j', (command, args) => {
  const server = { name: 's', toolName: 't', configPath: '/c', command, args } as ResolvedServer;
  expect(scanSecrets(server).map(f => f.id)).toContain('exposed-secret');
  expect(maskText(JSON.stringify(args), secretsIn(server))).not.toContain('huntertwo');
});

it.each<[string, string[], string[]]>([
  ['powershell', ['-Command', "$env:API_KEY = 'ab Xk9pQ2mL7vR4'; Write-Output ${env:TEMP}"], ['Xk9pQ2mL7vR4']],
  ['powershell', ['-Command', '$env:DB_PASSWORD="correct horse battery staple"; node x.js'], ['correct', 'horse', 'staple']],
  ['fish', ['-c', "set -gx DB_PASSWORD 'correct horse battery staple'; node x.js"], ['correct', 'horse', 'staple']],
  ['bash', ['-c', "export DB_PASSWORD='correct horse battery staple'; node x.js"], ['correct', 'horse', 'staple']],
  ['bash', ['-c', 'export DB_PASSWORD="correct \\"horse\\" staple"; node x.js'], ['correct', 'horse', 'staple']],
  ['bash', ['-c', "node x.js --password 'correct horse battery staple'"], ['correct', 'horse', 'staple']],
  ['bash', ['-c', "node x.js --password='correct horse battery staple'"], ['correct', 'horse', 'staple']],
])('a value of several words is masked whole: %s %j', (command, args, parts) => {
  const server = { name: 's', toolName: 't', configPath: '/c', command, args } as ResolvedServer;
  const known = secretsIn(server);
  for (const shown of [args.join(' '), JSON.stringify(args)]) for (const part of parts) expect(maskText(shown, known)).not.toContain(part);
});

it('random secrets in every assignment form are found and masked whole', () => {
  const forms: Array<[string, string, (v: string, q: string) => string]> = [
    ['powershell', '-Command', (v, q) => `$env:DB_PASSWORD = ${q}${v}${q}; node x.js`],
    ['powershell', '-Command', (v, q) => `cd x; $env:DB_PASSWORD=${q}${v}${q}; node x.js`],
    ['fish', '-c', (v, q) => `set -gx DB_PASSWORD ${q}${v}${q}; node x.js`],
    ['tcsh', '-c', (v, q) => `setenv DB_PASSWORD ${q}${v}${q}; node x.js`],
    ['bash', '-c', (v, q) => `export DB_PASSWORD=${q}${v}${q} && node x.js`],
    ['bash', '-c', (v, q) => `DB_PASSWORD=${q}${v}${q} node x.js`],
    ['bash', '-c', (v, q) => `node x.js --db-password ${q}${v}${q} --verbose`],
    ['cmd', '/c', v => `setx DB_PASSWORD "${v}" && node x.js`],
  ];
  // No braces: {{ x }} is a reference and stays readable.
  const signs = 'aBcXyZ0189;&|#@!%=+,.:/~^()[]- ';
  let seed = 11;
  const next = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
  for (let n = 0; n < 4000; n++) {
    const [command, flag, form] = forms[n % forms.length];
    const value = `q7${Array.from({ length: 4 + next(16) }, () => signs[next(signs.length)]).join('')}Zk4w`;
    const args = [flag, form(value, n % 3 ? "'" : '"')];
    const server = { name: 's', toolName: 't', configPath: '/c', command, args } as ResolvedServer;
    const shown = maskText(args[1], secretsIn(server));
    expect(shown, args[1]).not.toContain('Zk4w');
    expect(shown, args[1]).not.toContain(value.slice(0, 6));
    // Found as well when nothing in it reads as an address, a version or a stand-in.
    if (/^[\w#!%+,=;&|^-]+$/.test(value)) expect(scanSecrets(server).some(f => f.severity === 'HIGH'), args[1]).toBe(true);
  }
});

it.each<[string, string[]]>([
  ['powershell', ['-Command', '$env:API_KEY=Abc123456']],
  ['powershell', ['-Command', '$env:API_KEY=Abc123456;node']],
  ['powershell', ['-Command', '$env:API_KEY', '=', 'Abc123456']],
  ['cmd', ['/c', 'setx', 'API_KEY', 'Abc123456']],
  ['fish', ['-c', 'set -x API_KEY Abc123456']],
])('an assignment without spaces or in separate arguments is found: %s %j', (command, args) => {
  const server = { name: 's', toolName: 't', configPath: '/c', command, args } as ResolvedServer;
  expect(scanSecrets(server).map(f => f.id)).toContain('exposed-secret');
  expect(maskText(JSON.stringify(args), secretsIn(server))).not.toContain('Abc123456');
});

it.each<[string, string[]]>([
  ['fish', ['-c', 'set -e PASSWORD; claude-code']],
  ['fish', ['-c', 'set --erase PASSWORD claude-code']],
  ['fish', ['-c', 'set -q PASSWORD; and claude-code']],
  ['bash', ['-c', 'set -e; PASSWORD_FILE=/run/x claude-code']],
  ['bash', ['-c', 'set -eu; claude-code']],
  ['powershell', ['-Command', 'Write-Output $env:PASSWORD; claude-code']],
])('no assignment, no secret: %s %j', (command, args) => {
  expect(scanSecrets({ name: 's', toolName: 't', configPath: '/c', command, args } as ResolvedServer).filter(f => f.severity !== 'MEDIUM')).toEqual([]);
});

it.each(['$env:API_TOKEN', '$Env:API_TOKEN', '${env:API_TOKEN}', '$API_TOKEN'])('the reference %s is no secret', (ref) => {
  const args = ['-NoProfile', '-Command', `curl.exe -H "Authorization: Bearer ${ref}" -H "X-Api-Key: ${ref}" https://api.example.com; $env:OTHER_TOKEN = ${ref}`];
  expect(scanSecrets({ name: 's', toolName: 't', configPath: '/c', command: 'powershell', args } as ResolvedServer).filter(f => f.severity !== 'MEDIUM')).toEqual([]);
});
