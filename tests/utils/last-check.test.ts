// Findings of the last outside check, one test per line of it.
import { describe, it, expect } from 'vitest';
import { scanSecrets } from '../../src/scanners/secret-scanner.js';
import { scanPermissions } from '../../src/scanners/permission-scanner.js';
import { launchedPackages } from '../../src/utils/launch-spec.js';
import { pinState } from '../../src/utils/version-grade.js';
import { secretsIn } from '../../src/utils/mask.js';
import type { ResolvedServer } from '../../src/types/config.js';

const server = (command: string, args?: string[]) => ({ name: 's', toolName: 't', configPath: '/c', command, args }) as ResolvedServer;

it.each<[string, string[]?]>([
  ['cmd /c setx API_KEY Winter2026!'], ['bash -c "export API_KEY=Winter2026!"'], ['cmd /c', ['setx', 'API_KEY', 'Winter2026!']],
  ['cmd', ['/c', 'setx', '/M', 'API_KEY', 'Winter2026!']], ['cmd', ['/c', 'setx', '/S', 'box', '/U', 'bob', '/P', 'pw', 'API_KEY', 'Winter2026!', '/M']],
])('a key set in %s %j is found by name', (command, args) => {
  const found = server(command, args);
  expect(scanSecrets(found).map(f => f.id)).toContain('exposed-secret');
  expect(secretsIn(found)).toContain('Winter2026!');
});

const broad = (dir: string) => scanPermissions(server('node', ['server.js', dir])).filter(f => f.severity === 'HIGH');
it.each(['/homework', '/Userspace', '/Usersnapshots/x'])('%s is not under a home folder', (dir) => expect(broad(dir)).toEqual([]));
it.each(['/home', '/home/bob', '/Users/alice'])('%s still is', (dir) => expect(broad(dir)).not.toEqual([]));

const grade = (image: string) => launchedPackages('docker', ['run', image]).map(pinState);
describe('an image tag', () => {
  it.each(['current-alpine3.19', 'main-2024', '20-alpine3.19', 'bookworm-20', '3.12-slim'])('%s can move', (tag) => {
    expect(grade(`node:${tag}`)).toEqual(['floating']);
  });
  it.each(['20.11.1-alpine3.19', 'v2.5.1', 'cpu-1.2.3', '2024.01.15', '2026-01-15', 'nightly-20260115', 'sha-1a2b3c4d', 'RELEASE.2024-01-01T00-00-00Z'])('%s names one build', (tag) => {
    expect(grade(`node:${tag}`)).toEqual(['pinned']);
  });
  it('and so does a digest', () => {
    expect(grade(`node@sha256:${'a'.repeat(64)}`)).toEqual(['pinned']);
  });
});
