import { describe, it, expect, afterEach } from 'vitest';
import { execa } from 'execa';
import fs from 'fs';
import os from 'os';
import path from 'path';

const CLI_PATH = path.resolve('./dist/index.js');
const FIXTURE = path.resolve('./tests/fixtures/valid-config.json');

describe('CI mode statelessness (TQ-S-03 ticket 6)', () => {
  let home: string | undefined;

  afterEach(() => {
    if (home) fs.rmSync(home, { recursive: true, force: true });
    home = undefined;
  });

  it('writes no state files under HOME during an offline ci scan', async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'ci-stateless-'));
    const out = path.join(home, 'report.json');
    try {
      await execa('node', [CLI_PATH, 'ci', '--offline', '--max-severity', 'critical',
        '-c', FIXTURE, '--output', out], { stdin: 'ignore', env: { HOME: home } });
    } catch {
      // Exit code varies with findings; state writes are the subject here.
    }
    expect(fs.existsSync(path.join(home, '.mcp-scan'))).toBe(false);
  }, 30000);
});
