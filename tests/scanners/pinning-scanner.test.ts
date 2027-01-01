import { describe, it, expect } from 'vitest';
import { scanPinning } from '../../src/scanners/package-scanner.js';

describe('Pinning Scanner (TQ-S-03 ticket 1)', () => {
  it('flags @latest on npx as HIGH', () => {
    const findings = scanPinning({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-memory@latest'],
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe('unpinned-package');
    expect(findings[0].severity).toBe('HIGH');
  });

  it('flags @latest on uvx as HIGH', () => {
    const findings = scanPinning({
      name: 'test', toolName: 't', configPath: 'p', command: 'uvx',
      args: ['mcp-server-fetch@latest'],
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe('HIGH');
  });

  it('flags a missing version as MEDIUM, not HIGH', () => {
    const findings = scanPinning({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-memory'],
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe('unpinned-package');
    expect(findings[0].severity).toBe('MEDIUM');
  });

  it('passes an exact pinned version', () => {
    const findings = scanPinning({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-memory@1.2.3'],
    });
    expect(findings).toHaveLength(0);
  });

  it('flags a caret range as HIGH: it is not one release', () => {
    const findings = scanPinning({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-memory@^1.2.3'],
    });
    expect(findings.map(f => f.severity)).toEqual(['HIGH']);
  });

  it('flags @latest named through --package=', () => {
    const findings = scanPinning({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '--package=@modelcontextprotocol/server-memory@latest', 'memory'],
    });
    expect(findings.some(f => f.severity === 'HIGH')).toBe(true);
  });

  it('ignores non-launcher commands', () => {
    const findings = scanPinning({
      name: 'test', toolName: 't', configPath: 'p', command: '/usr/local/bin/my-server',
      args: ['--latest'],
    });
    expect(findings).toHaveLength(0);
  });
});
