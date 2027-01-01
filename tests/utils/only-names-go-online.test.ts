// Only a validated package name may leave the machine. A fake fetch records
// every request the network checks make for hostile launch lines.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { scanRegistry } from '../../src/scanners/registry-scanner.js';
import { scanPackageDeep } from '../../src/scanners/package-scanner.js';
import { scanSupplyChain } from '../../src/scanners/supply-chain-scanner.js';
import type { ResolvedServer } from '../../src/types/config.js';

const TOKEN = 'ghp_' + 'Ab1'.repeat(13);
const LOWER = 'deadbeef'.repeat(5);
const UUID = '123e4567-e89b-42d3-a456-426614174000';
const SECRETS = [TOKEN, LOWER, UUID, 'hunter2hunter2', 'sk-ant-api03-' + 'q7'.repeat(20)];

const LAUNCHES: Array<[string, string[]]> = [];
for (const secret of SECRETS) {
  LAUNCHES.push(
    ['bunx', ['--token', secret, 'srv-one@1.0.0']],
    ['npx', ['--api-key', secret, 'srv-two@1.0.0']],
    ['pnpm', ['--loglevel', 'debug', 'dlx', '--password', secret, 'srv-three@^2']],
    ['yarn', ['dlx', '--secret', secret, 'srv-four@>=1 <2']],
    ['npx', ['--zz', 'v', 'srv-five', secret]],
    ['bunx', [`srv-six@${secret}`]],
    ['bunx', [`srv-seven@1.0.0-${LOWER}`]],
    ['deno', ['run', `npm:@scope/srv@1.2.3`, secret]],
    ['npx', ['srv-eight', '--token', secret]],
  );
}
// Alone in the package position a plain word is the package name; a token still is not.
for (const secret of SECRETS.filter(s => s !== 'hunter2hunter2')) LAUNCHES.push(['npx', [secret]]);
LAUNCHES.push(['bunx', ['--env-file', '.env.local', 'srv-nine@latest']], ['pnpm', ['dlx', 'srv@>=1']]);

describe('online checks send package names and nothing else', () => {
  const requests: Array<{ url: string; body: string }> = [];
  beforeEach(() => {
    requests.length = 0;
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: { body?: string }) => {
      requests.push({ url: String(url), body: init?.body ?? '' });
      return { ok: true, status: 200, json: async () => ({ 'dist-tags': { latest: '9.9.9' }, versions: { '9.9.9': {} }, vulns: [] }) };
    }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('for hostile launch lines', async () => {
    for (const [command, args] of LAUNCHES) {
      const server = { name: 's', toolName: 't', configPath: '/c.json', command, args } as ResolvedServer;
      await scanRegistry(server);
      await scanPackageDeep(server);
      await scanSupplyChain(server);
    }
    expect(requests.length).toBeGreaterThan(0);
    const NAME = /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
    for (const { url, body } of requests) {
      if (url === 'https://api.osv.dev/v1/query') {
        const sent = JSON.parse(body);
        expect(Object.keys(sent)).toEqual(['package']);
        expect(sent.package).toEqual({ ecosystem: 'npm', name: expect.stringMatching(NAME) });
      } else {
        const path = /^https:\/\/registry\.npmjs\.org\/([^/]+)(\/latest)?$/.exec(url);
        expect(path, url).not.toBeNull();
        expect(decodeURIComponent(path![1]), url).toMatch(NAME);
        expect(body).toBe('');
      }
      for (const text of [...SECRETS, '.env.local', 'latest@', '1.0.0', '>=', '^2']) {
        expect(decodeURIComponent(url) + body, `${text} left the machine`).not.toContain(text);
      }
    }
  });
});
