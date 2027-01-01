// A key can stand anywhere in a launch, and no list of places is ever complete.
// So: a random secret at a random position never comes out of maskReport.
import { describe, it, expect } from 'vitest';
import { maskReport } from '../../src/utils/mask.js';
import type { ResolvedServer } from '../../src/types/config.js';

let seed = 20270101;
const next = (n: number) => (seed = (seed * 48271) % 2147483647) % n;
const pick = <T>(list: ArrayLike<T>) => list[next(list.length)];

const LETTERS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
const MIXED = `${LETTERS}0123456789`;
const SIGNS = `${MIXED}!#$%&()*+,-./:;<=>?@[]^_{|}~`;
const word = (chars: string) => Array.from({ length: 8 + next(17) }, () => pick(chars)).join('');

type Entry = Record<string, unknown>;
const PKG = '@modelcontextprotocol/server-everything@1.0.0';
const line = (s: string) => pick([`server --x '${s}'`, `server '${s}' && echo done`, `cd /srv; run '${s}'`, `X_VALUE='${s}' node s.js`, `tool -p'${s}'`]);
const bare = (s: string) => (/^[\w./:+-]+$/.test(s) ? s : `'${s}'`);

// The package, image and host positions are readable on purpose and not here.
const PLACES: Array<(s: string, u: string) => Entry> = [
  s => ({ command: 'npx', args: ['-y', PKG, s] }),
  s => ({ command: 'npx', args: ['--whatever', s, PKG] }),
  s => ({ command: 'node', args: ['server.js', s, '--verbose'] }),
  s => ({ command: 'node', args: ['server.js', `--thing=${s}`] }),
  s => ({ command: 'node', args: ['server.js', '--thing', s] }),
  s => ({ command: 'node', args: ['server.js', `-p${s}`] }),
  s => ({ command: 'node', args: ['server.js', `THING=${s}`] }),
  s => ({ command: 'node', args: ['server.js'], env: { SETTING: s } }),
  s => ({ url: 'https://mcp.example.com/sse', headers: { 'X-Thing': s } }),
  s => ({ url: 'https://mcp.example.com/sse', headers: { Authorization: `Bearer ${s}` } }),
  (_s, u) => ({ url: `https://${u}@mcp.example.com/sse` }),
  (_s, u) => ({ url: `https://bob:${u}@mcp.example.com/sse` }),
  (_s, u) => ({ url: `https://mcp.example.com/sse?x=${u}` }),
  (_s, u) => ({ url: `https://mcp.example.com/sse?a=1&${u}=2` }),
  (_s, u) => ({ url: `https://mcp.example.com/hooks/${u}/sse` }),
  (_s, u) => ({ command: 'npx', args: ['-y', 'mcp-remote@1.0.0', `https://mcp.example.com/${u}`] }),
  s => ({ command: 'node', args: ['server.js'], somethingNew: [{ deep: { value: s } }] }),
  s => ({ command: 'bash', args: ['-c', line(s)] }),
  s => ({ command: 'sh', args: ['-lc', `server ${bare(s)}`] }),
  s => ({ command: 'fish', args: ['-c', `set -gx THING '${s}'; run`] }),
  s => ({ command: 'powershell', args: ['-Command', `$env:THING = '${s}'; node s.js`] }),
  s => ({ command: 'cmd', args: ['/c', `setx THING "${s}" && node s.js`] }),
  s => ({ command: 'cmd', args: ['/c', 'setx', '/M', 'THING', s] }),
  s => ({ command: `cmd /c setx THING ${s}` }),
  s => ({ command: `node server.js ${s}` }),
  s => ({ command: 'docker', args: ['run', '-i', '--rm', '-e', `THING=${s}`, 'mcp/fs:1.0.0'] }),
  s => ({ command: 'docker', args: ['run', '-i', '--rm', 'mcp/fs:1.0.0', s] }),
  s => ({ command: 'docker', args: ['run', '-e', s, 'mcp/fs:1.0.0'] }),
];

// Every string of the entry, quoted the way a finding quotes it.
const strings = (v: unknown): string[] => (typeof v === 'string' ? [v] : v && typeof v === 'object' ? Object.values(v).flatMap(strings) : []);

function shown(entry: Entry): string {
  const server = { name: 's', toolName: 't', configPath: '/c.json', ...entry } as ResolvedServer;
  const report = {
    results: [{
      serverName: 's', toolName: 't', configPath: '/c.json', connection: { command: server.command, args: server.args, url: server.url },
      findings: [{ id: 'exposed-secret', severity: 'HIGH', description: strings(entry).map(s => `'${s}'`).join(' ') }],
    }],
  };
  return JSON.stringify(maskReport(report as never, [server]).results);
}

describe('a random secret anywhere in a launch', () => {
  it('never comes out of maskReport', () => {
    const leaks: string[] = [];
    for (let n = 0; n < 10000; n++) {
      const secret = word([LETTERS, MIXED, SIGNS][n % 3]);
      const inUrl = /^[\w.~!$*+,;=:-]+$/.test(secret) ? secret : encodeURIComponent(secret);
      const place = next(PLACES.length);
      const out = shown(PLACES[place](secret, inUrl));
      const forms = [secret, inUrl].map(f => JSON.stringify(f).slice(1, -1));
      if (forms.some(f => out.includes(f))) leaks.push(`place ${place}: ${secret} in ${out.slice(0, 300)}`);
    }
    expect(leaks.slice(0, 5), `${leaks.length} of 10000 leak`).toEqual([]);
  }, 20000);
});
