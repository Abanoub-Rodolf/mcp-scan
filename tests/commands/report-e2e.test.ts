// P1 (round 3): masked identity must not collapse distinct servers in
// report dedupe. These go through the real runScan and maskReport (no
// mock of scan.js), so the masked fields report.ts actually sees are the
// ones under test. Each name below is 24 distinct characters, entropy
// log2(24) > 4.5, so secretsIn treats it as a secret and masks it.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { runMultiConfigReport } from '../../src/commands/report.js';
import { maskReport, resultIdentity } from '../../src/utils/mask.js';
import { logger } from '../../src/utils/logger.js';

const NAME_A = 'abcdefghijklmnopqrstuvwx';
const NAME_B = 'bcdefghijklmnopqrstuvwxy';

describe('report dedupe after masking (real runScan/maskReport)', () => {
  let tmpDir: string;
  let home: string;
  const savedLogger = { toStderr: logger.toStderr, isSilent: logger.isSilent, isVerbose: logger.isVerbose };
  const savedHome = process.env.MCP_SCAN_HOME;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-report-e2e-'));
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-report-e2e-home-'));
    process.env.MCP_SCAN_HOME = home;
    Object.assign(logger, savedLogger);
  });

  afterEach(() => {
    Object.assign(logger, savedLogger);
    if (savedHome === undefined) delete process.env.MCP_SCAN_HOME; else process.env.MCP_SCAN_HOME = savedHome;
    vi.restoreAllMocks();
    fs.rmSync(tmpDir, { recursive: true, force: true });
    fs.rmSync(home, { recursive: true, force: true });
  });

  const capture = async (options: { configs: string; json?: boolean }) => {
    const stdout = vi.spyOn(console, 'log').mockImplementation(() => {});
    const stderr = vi.spyOn(console, 'error').mockImplementation(() => {});
    await runMultiConfigReport(options);
    const out = stdout.mock.calls.map(c => c.join(' ')).join('\n');
    const err = stderr.mock.calls.map(c => c.join(' ')).join('\n');
    stdout.mockRestore();
    stderr.mockRestore();
    return { stdout: out, stderr: err };
  };

  const write = (name: string, servers: Record<string, unknown>) =>
    fs.writeFileSync(path.join(tmpDir, name), JSON.stringify({ mcpServers: servers }));

  it('(a) keeps two servers in one file whose names both mask to [redacted]', async () => {
    write('mcp.json', {
      [NAME_A]: { command: 'node', args: ['server.js'] },
      [NAME_B]: { command: 'node', args: ['server2.js'] },
    });

    const jsonRun = await capture({ configs: tmpDir, json: true });
    const report = JSON.parse(jsonRun.stdout);
    expect(report.results).toHaveLength(2);
    expect(report.totalScanned).toBe(2);
    expect(jsonRun.stdout).not.toContain(NAME_A);
    expect(jsonRun.stdout).not.toContain(NAME_B);
    expect(jsonRun.stdout).toContain('[redacted]');
    expect(report.results.map((r: { serverName: string }) => r.serverName)).toEqual(['[redacted]', '[redacted]']);

    Object.assign(logger, savedLogger);
    const textRun = await capture({ configs: tmpDir });
    const text = `${textRun.stdout}\n${textRun.stderr}`;
    expect(text).not.toContain(NAME_A);
    expect(text).not.toContain(NAME_B);
    expect(text).toContain('2 servers scanned');
  });

  it('(b) keeps two files whose paths differ only by a high-entropy secret segment', async () => {
    write(`${NAME_A}.json`, { [NAME_A]: { command: 'node', args: ['server.js'] } });
    write(`${NAME_B}.json`, { [NAME_B]: { command: 'node', args: ['server2.js'] } });

    const jsonRun = await capture({ configs: tmpDir, json: true });
    const report = JSON.parse(jsonRun.stdout);
    expect(report.results).toHaveLength(2);
    expect(report.totalScanned).toBe(2);
    expect(jsonRun.stdout).not.toContain(NAME_A);
    expect(jsonRun.stdout).not.toContain(NAME_B);
    expect(jsonRun.stderr).not.toContain(NAME_A);
    expect(jsonRun.stderr).not.toContain(NAME_B);

    Object.assign(logger, savedLogger);
    const textRun = await capture({ configs: tmpDir });
    const text = `${textRun.stdout}\n${textRun.stderr}`;
    expect(text).not.toContain(NAME_A);
    expect(text).not.toContain(NAME_B);
    expect(text).toContain('2 servers scanned');
  });

  it('resultIdentity distinguishes masked results from unmasked fields, without leaking them', () => {
    const unmasked = {
      results: [
        { serverName: NAME_A, toolName: 'mcp', configPath: '/tmp/mcp.json', findings: [], scanDurationMs: 1 },
        { serverName: NAME_B, toolName: 'mcp', configPath: '/tmp/mcp.json', findings: [], scanDurationMs: 1 },
      ],
      totalScanned: 2, criticalCount: 0, highCount: 0, mediumCount: 0, lowCount: 0, infoCount: 0, totalDurationMs: 1,
    } as never;
    const masked = maskReport(unmasked, [
      { name: NAME_A, toolName: 'mcp', configPath: '/tmp/mcp.json', command: 'node', args: ['server.js'] },
      { name: NAME_B, toolName: 'mcp', configPath: '/tmp/mcp.json', command: 'node', args: ['server2.js'] },
    ] as never);
    expect(masked.results.map(r => r.serverName)).toEqual(['[redacted]', '[redacted]']);
    expect(resultIdentity(masked.results[0])).not.toBe(resultIdentity(masked.results[1]));
    const json = JSON.stringify(masked);
    expect(json).not.toContain(NAME_A);
    expect(json).not.toContain(NAME_B);
    // A result that never went through maskReport falls back to its fields.
    expect(resultIdentity(masked.results[0] as never)).not.toContain(NAME_A);
    const plain = { serverName: 'docs', toolName: '.mcp', configPath: '.mcp.json', findings: [] } as never;
    expect(resultIdentity(plain)).toBe('.mcp.json:.mcp:docs:[]');
  });
});
