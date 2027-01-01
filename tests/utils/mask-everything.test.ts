// Masking never depends on a list of fields: any string in a server entry can
// be quoted by a finding, and every output masks once more on the way out.
import { describe, it, expect, vi } from 'vitest';
import { maskReport, secretsIn } from '../../src/utils/mask.js';
import { scanNetworkEgress } from '../../src/scanners/network-egress-scanner.js';
import { printJsonReport } from '../../src/utils/json-reporter.js';
import { generateSarif } from '../../src/utils/sarif-reporter.js';
import { generateHtmlReport } from '../../src/utils/html-reporter.js';
import type { ResolvedServer } from '../../src/types/config.js';

const SECRET = 'S3cr3tValu3!';
const URL_ = `https://api.example.com/v1?api_key=${SECRET}`;
const entry = (extra: Record<string, unknown>) =>
  ({ name: 's', toolName: 't', configPath: '/c.json', command: 'node', args: ['server.js'], ...extra }) as ResolvedServer;
const report = (description: string) => ({
  results: [{ serverName: 's', toolName: 't', configPath: '/c.json', findings: [{ id: 'network-egress-unknown', severity: 'MEDIUM', description }] }],
  totalScanned: 1, totalDurationMs: 1, criticalCount: 0, highCount: 0, mediumCount: 1, lowCount: 0, infoCount: 0,
  timestamp: '2027-01-01T00:00:00.000Z', version: '0',
}) as never;

describe('every string leaf of a server entry is masked', () => {
  it.each([
    ['description', { description: URL_ }],
    ['schema', { schema: { properties: { base: { default: URL_ } } } }],
    ['unknown field', { somethingNew: [{ deep: { url: URL_ } }] }],
  ])('URL secret in %s', (_where, extra) => {
    const server = entry(extra);
    const masked = JSON.stringify(maskReport(report(JSON.stringify(scanNetworkEgress(server))), [server]));
    expect(masked).toContain('api.example.com');
    expect(masked).not.toContain(SECRET);
  });

  it('a value under a secret name in an unknown field', () => {
    expect(secretsIn(entry({ auth: { apiKey: 'plainvalue99' } }))).toContain('plainvalue99');
  });

  it('prose in a description does not blank ordinary words', () => {
    expect(secretsIn(entry({ description: 'Pass --api-key before starting. Password: required' }))).toEqual([]);
  });

  it('a broken escape in embedded JSON neither stops the scan nor prints the value', () => {
    const server = entry({ args: ['{"api_key":"hunter2hunter\\q"}'] });
    const masked = JSON.stringify(maskReport(report(`value hunter2hunter\\q`), [server]));
    expect(masked).not.toContain('hunter2hunter');
  });
});

describe('the last step before output masks again', () => {
  const raw = report(`Server contacts ${URL_}`);
  it('JSON', () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    printJsonReport(raw);
    const text = log.mock.calls.join('\n');
    log.mockRestore();
    expect(text).not.toContain(SECRET);
  });
  it('SARIF', () => expect(JSON.stringify(generateSarif(raw))).not.toContain(SECRET));
  it('HTML', () => expect(generateHtmlReport(raw)).not.toContain(SECRET));
});

it('a percent-encoded secret name in a URL', () => {
  expect(secretsIn(entry({ description: `https://a.example.com/x?api%5Fkey=${SECRET}` }))).toContain(SECRET);
});
