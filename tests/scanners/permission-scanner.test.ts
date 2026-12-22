import { describe, it, expect } from 'vitest';
import { scanPermissions } from '../../src/scanners/permission-scanner.js';

describe('Permission Scanner', () => {
  it('should flag dangerous paths like /', () => {
    const findings = scanPermissions({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-filesystem', '/']
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe('excessive-permissions');
  });

  it('should flag broad paths like /Users', () => {
    const findings = scanPermissions({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-filesystem', '/Users/username']
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe('broad-filesystem-access');
  });

  it('should pass specific project paths', () => {
    const findings = scanPermissions({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-filesystem', '/Users/username/Projects/my-app']
    });
    expect(findings).toHaveLength(0);
  });
});

describe('Permission Scanner docker launches (TQ-S-03 ticket 2)', () => {
  it('flags docker --privileged as HIGH', () => {
    const findings = scanPermissions({
      name: 'test', toolName: 't', configPath: 'p', command: 'docker',
      args: ['run', '--privileged', 'example/image:latest'],
    });
    expect(findings.some(f => f.id === 'excessive-permissions' && f.severity === 'HIGH')).toBe(true);
  });

  it('flags a host root mount as HIGH', () => {
    const findings = scanPermissions({
      name: 'test', toolName: 't', configPath: 'p', command: 'docker',
      args: ['run', '-v', '/:/host', 'example/image:latest'],
    });
    expect(findings.some(f => f.id === 'excessive-permissions' && f.severity === 'HIGH')).toBe(true);
  });

  it('passes an ordinary docker launch with a scoped volume', () => {
    const findings = scanPermissions({
      name: 'test', toolName: 't', configPath: 'p', command: 'docker',
      args: ['run', '--rm', '-v', '/data:/data', 'example/image:1.0.0'],
    });
    expect(findings).toHaveLength(0);
  });
});
