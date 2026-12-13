import { describe, it, expect } from 'vitest';
import { execa } from 'execa';
import path from 'path';
import fs from 'fs';
import os from 'os';

// A config that cannot be read or parsed is an error, not a clean scan:
// the CI gate must fail instead of reporting 0 findings with exit 0.
const CLI_PATH = path.resolve('./dist/index.js');

async function runCiOn(configPath: string) {
  let error: any;
  let stdout = '';
  try {
    const r = await execa('node', [CLI_PATH, 'ci', '--offline', '--config', configPath], { stdin: 'ignore' });
    stdout = r.stdout;
  } catch (e: any) {
    error = e;
    stdout = e.stdout;
  }
  return { error, report: JSON.parse(stdout) };
}

describe('CI invalid config handling', () => {
  it('fails when the config file contains malformed JSON', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-ci-'));
    const bad = path.join(dir, 'broken.json');
    fs.writeFileSync(bad, '{"mcpServers": {"x": ');
    const { error, report } = await runCiOn(bad);
    expect(error?.exitCode).toBe(1);
    expect(report.criticalCount).toBeGreaterThan(0);
    const ids = report.results.flatMap((r: any) => r.findings.map((f: any) => f.id));
    expect(ids).toContain('invalid-config');
  }, 30000);

  it('fails when the config path does not exist', async () => {
    const missing = path.join(os.tmpdir(), 'mcp-scan-ci-definitely-missing.json');
    const { error, report } = await runCiOn(missing);
    expect(error?.exitCode).toBe(1);
    expect(report.criticalCount).toBeGreaterThan(0);
  }, 30000);

  it('fails when the config file is empty', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-ci-'));
    const empty = path.join(dir, 'empty.json');
    fs.writeFileSync(empty, '');
    const { error, report } = await runCiOn(empty);
    expect(error?.exitCode).toBe(1);
    expect(report.criticalCount).toBeGreaterThan(0);
  }, 30000);
});
