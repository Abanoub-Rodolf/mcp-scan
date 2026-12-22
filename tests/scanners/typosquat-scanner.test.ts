import { describe, it, expect } from 'vitest';
import { scanTyposquat } from '../../src/scanners/typosquat-scanner.js';

describe('Typosquat Scanner', () => {
  it('should flag slightly misspelled official packages', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', 'server-githb']
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe('typosquat-detection');
  });

  it('grades the --package= value, not the bin after it', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '--package=server-githb', 'gh-mcp']
    });
    expect(findings.map(f => f.id)).toEqual(['typosquat-detection']);
  });

  it('should flag homoglyph substitutions', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', 'server-g1thub']
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].description).toContain('homoglyph substitution');
  });

  it('should flag missing hyphens', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', 'servergithub']
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].description).toContain('missing or extra hyphen');
  });

  it('should pass exact official matches', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-github']
    });
    expect(findings).toHaveLength(0);
  });

  it('should pass trusted community matches', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', 'slack-mcp']
    });
    expect(findings).toHaveLength(0);
  });

  it('should pass completely unrelated packages', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', 'my-custom-internal-server']
    });
    expect(findings).toHaveLength(0);
  });
});

describe('Typosquat Scanner unscoped names and uvx (TQ-S-03 ticket 5)', () => {
  it('flags a misspelling of mcp-server-fetch over uvx', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'uvx',
      args: ['mcp-server-ftch'],
    });
    expect(findings.some(f => f.id === 'typosquat-detection')).toBe(true);
  });

  it('flags mcpserver-fetch (missing hyphen) over npx', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', 'mcpserver-fetch'],
    });
    expect(findings.some(f => f.id === 'typosquat-detection')).toBe(true);
  });

  it('flags mcp-serer-fetch (missing letter) over npx', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', 'mcp-serer-fetch'],
    });
    expect(findings.some(f => f.id === 'typosquat-detection')).toBe(true);
  });

  it('passes the exact mcp-server-fetch over uvx', () => {
    const findings = scanTyposquat({
      name: 'test', toolName: 't', configPath: 'p', command: 'uvx',
      args: ['mcp-server-fetch'],
    });
    expect(findings.some(f => f.id === 'typosquat-detection')).toBe(false);
  });
});
