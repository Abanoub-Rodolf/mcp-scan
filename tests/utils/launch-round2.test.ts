// A launch is read the same way wherever it stands: variables, docker commands
// and shell lines all pass the one wrapper walk.
import { describe, it, expect } from 'vitest';
import { unwrapLaunch, launchedPackages } from '../../src/utils/launch-spec.js';
import { scanPinning } from '../../src/scanners/package-scanner.js';
import { scanPermissions } from '../../src/scanners/permission-scanner.js';
import type { ResolvedServer } from '../../src/types/config.js';

const server = (command: string, args?: string[]) => ({ name: 's', toolName: 't', configPath: '/c', command, args }) as ResolvedServer;
const specs = (command: string, args: string[] = []) => launchedPackages(command, args).map(p => p.spec);

describe('a command held in a variable', () => {
  it.each<[string, string[]?]>([
    ['$MCP_CMD'], ['${MCP_SERVER_CMD}'], ['%MCP_CMD%'], ['$env:MCP_CMD'], ['${env:MCP_CMD}'], ['!MCP_CMD!'],
    ['${MCP_CMD:-npx}'], ['$MCP_CMD --stdio'], ['cmd', ['/c', '%MCP_CMD%']], ['pwsh', ['-Command', '& $env:MCP_CMD']],
    ['powershell', ['-NoProfile', '-c', '$env:MCP_CMD']], ['env', ['$MCP_CMD']], ['sudo', ['sh', '-c', '$MCP_CMD']],
    ['powershell', ['-EncodedCommand', 'bgBwAHgA']],
  ])('%s %j is reported unreadable', (command, args = []) => {
    expect(unwrapLaunch(command, args).unreadable).not.toEqual([]);
  });

  it.each<[string, string[]?]>([
    ['${workspaceFolder}/bin/server'], ['%APPDATA%\\npm\\npx.cmd', ['-y', 'a@1.0.0']], ['node', ['$HOME/x.js']],
  ])('%s stays readable', (command, args = []) => {
    expect(unwrapLaunch(command, args).unreadable).toEqual([]);
  });
});

describe('the command after a docker image', () => {
  it.each([
    [['run', '--rm', 'alpine', 'sh', '-c', 'npx evil-pkg@latest']],
    [['run', 'node:22', '/usr/local/bin/npx', 'evil-pkg@latest']],
    [['run', 'node:22', 'tini', '--', 'NPX.CMD', 'evil-pkg@latest']],
    [['run', '--entrypoint', 'npx', 'node:22', 'evil-pkg@latest']],
    [['run', '--entrypoint=sh', 'node:22', '-c', 'npx evil-pkg@latest']],
    [['run', 'node:22', 'env', 'A=1', 'bash', '-lc', 'npx evil-pkg@latest']],
  ])('%j', args => {
    expect(specs('docker', args)).toContain('evil-pkg@latest');
  });

  it('a container named after a runner is not a launch', () => {
    expect(specs('docker', ['run', '--name', 'npx', 'img:1', '--allow', 'npx', 'node'])).toEqual(['img:1']);
  });
});

describe('a whole shell line in the command field', () => {
  const pinned = '@modelcontextprotocol/server-filesystem@1.2.3';
  it.each([`sh -c 'npx ${pinned}'`, `bash -lc "npx ${pinned}"`, `pwsh -Command 'npx ${pinned}'`])('%s stays quiet', command => {
    expect(scanPinning(server(command))).toEqual([]);
    expect(specs(command)).toEqual([pinned]);
  });

  it('an apostrophe inside a Windows path is not a quote', () => {
    expect(unwrapLaunch("C:\\Users\\O'Brien\\npm\\npx.cmd", ['a@1.0.0']).unreadable).toEqual([]);
  });

  it('args go to the last command of a chain', () => {
    expect(specs('cd /app && npx', ['-y', 'evil-pkg@latest'])).toContain('evil-pkg@latest');
  });
});

describe('paths are normalised before every permission rule', () => {
  const high = (command: string, args?: string[]) => scanPermissions(server(command, args)).some(f => f.severity === 'HIGH');
  it.each(['/Users/alice/', '/home/alice/', '/Users//alice', '/Users/alice/.', '/Users/alice/proj/..', '--root=/home/alice//',
    '//etc', '/tmp/../etc/', '/./', '~/.', '~/x/..', '~/..', '/root/.'])('%s is HIGH', path => {
    expect(high('node', ['server.js', path])).toBe(true);
  });

  it.each([['-v', '/./:/host'], ['-v', '//:/host'], ['-v=/tmp/..:/host'], ['--volume=/./:/host'], ['-iv', '/.:/host'],
    ['--mount', 'type=bind,source=/./,target=/host'], ['--mount=type=bind,src=//,dst=/host']])('docker %j mounts the host root', (...mount) => {
    expect(high('docker', ['run', ...mount, 'img:1.2.3'])).toBe(true);
  });

  it('reads a docker line written into the command field', () => {
    expect(high('docker run -v /:/host img:1.2.3')).toBe(true);
  });

  it('a project folder with a trailing slash stays quiet', () => {
    expect(high('node', ['/Users/alice/projects/app/', '~/projects/app/'])).toBe(false);
  });
});

describe('brothers of the same faults', () => {
  it.each<[string, string[]]>([
    ['sh', ['-c', 'eval "$CMD"']], ['sh', ['-c', '`which npx` -y a@1.0.0']],
  ])('%s %j is reported unreadable', (command, args) => {
    expect(unwrapLaunch(command, args).unreadable).not.toEqual([]);
  });

  it.each<[string, string[]]>([
    ['sh', ['-c', '--', 'npx evil-pkg@latest']], ['fish', ['--command', 'npx evil-pkg@latest']], ['sh', ['-c', 'eval "npx evil-pkg@latest"']],
  ])('%s %j is read', (command, args) => {
    expect(specs(command, args)).toContain('evil-pkg@latest');
  });

  it.each(['/etc:/data', '/Users/alice:/data', '/home/alice/:/data:ro', '~:/data'])('mounting %s is HIGH', mount => {
    expect(scanPermissions(server('docker', ['run', '-v', mount, 'img:1.2.3'])).some(f => f.severity === 'HIGH')).toBe(true);
  });

  it('mounting a project folder stays quiet', () => {
    expect(scanPermissions(server('docker', ['run', '-v', '/Users/alice/projects/app:/data', 'img:1.2.3']))).toEqual([]);
  });
});

describe('everyday lines that only look like a variable command', () => {
  it.each<[string, string[]]>([
    ['powershell', ['-c', "$env:NODE_ENV = 'production'; npx a@1.0.0"]],
    ['pwsh', ['-Command', '$port=3000; npx a@1.0.0']],
    ['bash', ['-lc', 'eval "$(fnm env)"; npx a@1.0.0']],
    ['sh', ['-c', 'eval `ssh-agent -s` && npx a@1.0.0']],
    ['docker', ['run', '-i', '--rm', 'mcp/filesystem:1.0.0', '${workspaceFolder}']],
  ])('%s %j stays readable', (command, args) => {
    expect(unwrapLaunch(command, args).unreadable).toEqual([]);
  });
});

describe('a --mount host folder', () => {
  const found = (...mount: string[]) => scanPermissions(server('docker', ['run', ...mount, 'img:1.2.3']));
  it.each([['--mount', 'type=bind,source=/etc,target=/data'], ['--mount=type=bind,src=/home/alice/,dst=/data']])('%j is HIGH', (...mount) => {
    expect(found(...mount).some(f => f.severity === 'HIGH')).toBe(true);
  });
  it('a project folder stays quiet', () => {
    expect(found('--mount', 'type=bind,source=/Users/alice/projects/app,target=/etc/app')).toEqual([]);
  });
});
