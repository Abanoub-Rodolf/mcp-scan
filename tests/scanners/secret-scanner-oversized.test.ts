import { describe, it, expect } from 'vitest';
import { scanSecrets } from '../../src/scanners/secret-scanner.js';

// A huge env value must not hang the scan: pattern matching over an
// uncapped 100k value took ~9s (database URL regex backtracking).
describe('Secret Scanner oversized values', () => {
  it('scans a 100k value fast', () => {
    const start = Date.now();
    scanSecrets({
      name: 'test', toolName: 't', configPath: 'p', command: 'cmd',
      env: { BLOB: 'x'.repeat(100_000) }
    });
    expect(Date.now() - start).toBeLessThan(3000);
  }, 30000);

  it('still detects a normal secret alongside a huge value', () => {
    const findings = scanSecrets({
      name: 'test', toolName: 't', configPath: 'p', command: 'cmd',
      env: {
        TOKEN: 'ghp_' + 'abcdefghijklmnopqrstuvwxyz1234567890',
        BLOB: 'x'.repeat(100_000),
      }
    });
    expect(findings.some(f => f.id === 'exposed-secret')).toBe(true);
  }, 30000);
});
