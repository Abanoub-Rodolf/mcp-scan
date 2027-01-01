// A config is untrusted input. One huge argument must not stall the scan, so
// no check may use a pattern whose cost grows with the square of its length.
import { describe, it, expect } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

const MEGABYTE = 1024 * 1024;
// Each shape once made some check take seconds or minutes.
const UNITS = ['a', 'a,', 'a.', 'a-', 'A1b2', 'a://', 'a://b:', 'a.a@', 'http://a.', 'eyJ', 'npm:', '$(', '${', '${a', '{{', 'x', '<a',
  'sk-', 'sk-' + 'a'.repeat(48), 'sk-' + 'a'.repeat(48) + ',', 'sk_live_' + 'a'.repeat(24), 'github_pat_' + 'a'.repeat(82), 'password=', 'password=x;', 'git+', '\n', '\t ', 'a  ', 'curl ', 'nc ', 'python -c ', 'node ', 'call ', '-x v ', '"a:', '"a: b \\', "'-HToken: x ", 'a 1-', 'x:/y'];
const PLACES: Array<[string, (long: string) => object]> = [
  ['an npx argument', long => ({ command: 'npx', args: [long] })],
  ['a uvx requirement', long => ({ command: 'uvx', args: ['--with', long, 'srv'] })],
  ['a shell line', long => ({ command: 'sh', args: ['-c', long] })],
  ['an env value', long => ({ command: 'node', args: ['s.js'], env: { API_TOKEN: long } })],
  ['a server url', long => ({ url: `https://h.example/${long}` })],
];

describe('a 1 MB value is scanned in seconds, not minutes', () => {
  it.each(UNITS)('made of %j', async (unit) => {
    const { runScan } = await import('../../src/commands/scan.js');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-long-'));
    const long = unit.repeat(Math.ceil(MEGABYTE / unit.length));
    const config = path.join(dir, 'mcp.json');
    try {
      for (const [place, entry] of PLACES) {
        fs.writeFileSync(config, JSON.stringify({ mcpServers: { s: entry(long) } }));
        const start = performance.now();
        const report = await runScan({ config, silent: true, offline: true, ci: true });
        expect(performance.now() - start, place).toBeLessThan(3000);
        expect(JSON.stringify(report).includes('scanner-error'), `${place}: a scanner crashed`).toBe(false);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30000);
});
