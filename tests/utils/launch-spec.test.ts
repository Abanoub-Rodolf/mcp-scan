import { describe, it, expect } from 'vitest';
import { launchedPackages, unwrapCommands } from '../../src/utils/launch-spec.js';

const one = (command: string, args: string[]) =>
  launchedPackages(command, args).map(p => `${p.ecosystem}:${p.name}:${p.version ?? '-'}`);

describe('launchedPackages', () => {
  it.each([
    ['npx', ['-y', '@scope/srv@1.2.3'], ['npm:@scope/srv:1.2.3']],
    ['npm', ['exec', '--', 'srv'], ['npm:srv:-']],
    ['bunx', ['--bun', 'srv@latest'], ['npm:srv:latest']],
    ['bun', ['x', 'srv'], ['npm:srv:-']],
    ['pnpm', ['dlx', 'srv@^2'], ['npm:srv:^2']],
    ['pnpm', ['--silent', 'dlx', '--package=srv@1.0.0', 'bin'], ['npm:srv:1.0.0']],
    ['pnpx', ['srv'], ['npm:srv:-']],
    ['yarn', ['dlx', '-q', '-p', 'srv@2.0.0', 'bin'], ['npm:srv:2.0.0']],
    ['uvx', ['mcp-server-fetch==1.0.0'], ['pypi:mcp-server-fetch:==1.0.0']],
    ['uvx', ['--python', '3.12', 'mcp-server-git@latest'], ['pypi:mcp-server-git:latest']],
    ['uvx', ['--from', 'pkg[cli]>=1,<2', 'tool', '--port', '80'], ['pypi:pkg:>=1,<2']],
    ['uv', ['tool', 'run', 'srv'], ['pypi:srv:-']],
    ['uv', ['--directory', '/x', 'run', '--with', 'mcp[cli]', '--with=httpx==0.27.0', 'server.py'], ['pypi:mcp:-', 'pypi:httpx:==0.27.0']],
    ['uv', ['run', 'server.py'], []],
    ['pipx', ['run', 'srv==2.1'], ['pypi:srv:==2.1']],
    ['pipx', ['run', '--spec', 'real-pkg==1.0', 'bin'], ['pypi:real-pkg:==1.0']],
    ['deno', ['run', '-A', 'npm:@scope/srv@1.0.0/cli'], ['npm:@scope/srv:1.0.0']],
    ['deno', ['run', '--allow-net', 'jsr:@scope/srv'], ['jsr:@scope/srv:-']],
    ['deno', ['run', 'main.ts'], []],
    ['docker', ['run', '-i', '--rm', '-e', 'TOKEN', 'mcp/fetch'], ['oci:mcp/fetch:-']],
    ['docker', ['--context', 'x', 'run', '-it', '--name=a', 'ghcr.io/o/i:1.2.3', 'serve'], ['oci:ghcr.io/o/i:1.2.3']],
    ['podman', ['run', '--network', 'host', 'localhost:5000/img:latest'], ['oci:localhost:5000/img:latest']],
    ['docker', ['container', 'run', '-v/a:/b', 'img@sha256:' + 'a'.repeat(64)], ['oci:img:sha256:' + 'a'.repeat(64)]],
    ['docker', ['compose', 'up'], []],
    ['npx', ['-y', './local-server'], []],
    ['npx', ['-y', 'github:owner/repo'], ['git:github:owner/repo:-']],
    ['uvx', ['--from', 'git+https://github.com/o/r@main', 'tool'], ['git:git+https://github.com/o/r:main']],
    ['npx', ['-y', 'alias@npm:real-pkg@1.0.0'], ['npm:real-pkg:1.0.0']],
    ['node', ['server.js'], []],
  ])('%s %j', (command, args, expected) => {
    expect(one(command, args)).toEqual(expected);
  });

  it.each([
    ['sh', ['-c', 'npx -y srv@1.0.0']],
    ['/bin/bash', ['-lc', 'export A=1 && exec npx -y "srv@1.0.0" --flag']],
    ['cmd', ['/c', 'npx', '-y', 'srv@1.0.0']],
    ['C:\\Windows\\System32\\cmd.exe', ['/d', '/s', '/c', 'npx -y srv@1.0.0']],
    ['env', ['-u', 'HOME', 'DEBUG=1', 'npx', '-y', 'srv@1.0.0']],
    ['/usr/bin/env', ['bash', '-c', 'cd /tmp; /usr/local/bin/npx -y srv@1.0.0 2>/dev/null']],
    ['C:\\Program Files\\nodejs\\npx.cmd', ['-y', 'srv@1.0.0']],
  ])('sees through %s %j', (command, args) => {
    expect(one(command, args)).toEqual(['npm:srv:1.0.0']);
  });

  it('does not read a quoted operator or an echoed command as a launch', () => {
    expect(one('sh', ['-c', 'echo "npx -y evil; x"'])).toEqual([]);
  });

  it('stops on absurd wrapper nesting', () => {
    expect(() => unwrapCommands('env', Array(50).fill('env'))).not.toThrow();
  });
});
