import { describe, it, expect, vi } from 'vitest';

const { inputs, coreMock, runScanMock } = vi.hoisted(() => {
  const inputs: Record<string, string> = {};
  return {
    inputs,
    coreMock: {
      getInput: vi.fn((name: string) => inputs[name] ?? ''),
      info: vi.fn(),
      setOutput: vi.fn(),
      setFailed: vi.fn(),
    },
    runScanMock: vi.fn(),
  };
});

vi.mock('@actions/core', () => coreMock);
vi.mock('../../src/lib.js', () => ({ runScan: runScanMock }));

function makeReport(counts: Partial<Record<'critical' | 'high' | 'medium' | 'low' | 'info', number>>) {
  const findings = Object.entries(counts).flatMap(([severity, count]) =>
    Array.from({ length: count }, (_, index) => ({
      id: `${severity}-finding-${index}`,
      severity: severity.toUpperCase(),
      description: 'test finding',
    }))
  );
  return {
    results: findings.length
      ? [{ serverName: 'test-server', toolName: 'test-tool', configPath: 'test.json', scanDurationMs: 0, findings }]
      : [],
    totalScanned: 1,
    criticalCount: counts.critical ?? 0,
    highCount: counts.high ?? 0,
    mediumCount: counts.medium ?? 0,
    lowCount: counts.low ?? 0,
    infoCount: counts.info ?? 0,
    totalDurationMs: 1,
    version: '2.4.1',
  };
}

async function runAction(inputValues: Record<string, string>, reportValue: ReturnType<typeof makeReport>) {
  vi.resetModules();
  for (const key of Object.keys(inputs)) delete inputs[key];
  inputs['severity'] = 'high';
  inputs['fail-on-findings'] = 'true';
  Object.assign(inputs, inputValues);
  coreMock.info.mockClear();
  coreMock.setOutput.mockClear();
  coreMock.setFailed.mockClear();
  runScanMock.mockReset();
  runScanMock.mockResolvedValue(reportValue);
  await import('../../action/src/action.js');
  await vi.waitFor(() => {
    expect(coreMock.info).toHaveBeenCalledWith(expect.stringMatching(/^Scan complete\./));
  });
}

describe('mcp-scan GitHub Action', () => {
  it('fails on medium findings when severity is medium', async () => {
    await runAction({ severity: 'medium' }, makeReport({ medium: 2 }));
    expect(coreMock.setOutput).toHaveBeenCalledWith('medium-count', 2);
    expect(coreMock.setFailed).toHaveBeenCalledWith(expect.stringContaining('2 findings at or above medium'));
  });

  it('fails on low findings when severity is low', async () => {
    await runAction({ severity: 'low' }, makeReport({ low: 1 }));
    expect(coreMock.setOutput).toHaveBeenCalledWith('low-count', 1);
    expect(coreMock.setFailed).toHaveBeenCalledWith(expect.stringContaining('1 finding at or above low'));
  });

  it('passes on medium-only findings when severity is high', async () => {
    await runAction({ severity: 'high' }, makeReport({ medium: 3 }));
    expect(coreMock.setOutput).toHaveBeenCalledWith('medium-count', 3);
    expect(coreMock.setFailed).not.toHaveBeenCalled();
  });

  it('passes when fail-on-findings is false even with critical and high findings', async () => {
    await runAction({ 'fail-on-findings': 'false', severity: 'high' }, makeReport({ critical: 1, high: 2 }));
    expect(coreMock.setOutput).toHaveBeenCalledWith('critical-count', 1);
    expect(coreMock.setOutput).toHaveBeenCalledWith('high-count', 2);
    expect(coreMock.setFailed).not.toHaveBeenCalled();
  });
});
