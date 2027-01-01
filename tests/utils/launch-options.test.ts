// A wrapper's options come in many spellings. Each one either leads to the
// package or is reported: none may end in silence.
import { describe, it, expect } from 'vitest';
import { unwrapLaunch, launchedPackages } from '../../src/utils/launch-spec.js';
import { extractServers } from '../../src/config/parser.js';
import { scanSecrets } from '../../src/scanners/secret-scanner.js';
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
  ])('%s %j', (command, args) => {
    expect(launchedPackages(command, args).map(p => p.spec)).toContain('evil@latest');
  });

  it.each<[string, string[]]>([
    ['env', ['--split-s=' + LINE]], ['env', ['--new-option', 'x']], ['bash', ['-c' + LINE]], ['sh', ['-c']],
    ['cmd', ['/s/c', LINE]], ['pwsh', ['-enco', 'bgBwAHgA']],
  ])('%s %j is reported when it cannot be read', (command, args) => {
    expect(unwrapLaunch(command, args).unreadable).not.toEqual([]);
  });

  it.each<[string, string[]]>([
    ['env', ['-i', 'A=b', 'node', 's.js']], ['bash', ['/opt/start.sh', '-c', 'x']], ['sh', ['-e', 'run.sh']],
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
