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

  it('should flag a bare home directory like /Users/username as HIGH (TQ-S-03 ticket 3)', () => {
    const findings = scanPermissions({
      name: 'test', toolName: 't', configPath: 'p', command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-filesystem', '/Users/username']
    });
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe('excessive-permissions');
    expect(findings[0].severity).toBe('HIGH');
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

describe('Permission Scanner tilde and home paths (TQ-S-03 ticket 3)', () => {
  const fs = (p: string) => ({
    name: 'test', toolName: 't', configPath: 'p', command: 'npx',
    args: ['-y', '@modelcontextprotocol/server-filesystem', p],
  });

  it('does not flag a named folder under home at HIGH', () => {
    const findings = scanPermissions(fs('~/projects/alpha'));
    expect(findings.filter(f => f.severity === 'HIGH')).toHaveLength(0);
  });

  it('flags bare ~ as HIGH', () => {
    const findings = scanPermissions(fs('~'));
    expect(findings.some(f => f.id === 'excessive-permissions' && f.severity === 'HIGH')).toBe(true);
  });

  it('flags one folder under home at MEDIUM only', () => {
    const findings = scanPermissions(fs('~/projects'));
    expect(findings.some(f => f.id === 'broad-filesystem-access' && f.severity === 'MEDIUM')).toBe(true);
    expect(findings.some(f => f.severity === 'HIGH')).toBe(false);
  });

  it('flags a bare home directory as HIGH', () => {
    const findings = scanPermissions(fs('/Users/username'));
    expect(findings.some(f => f.id === 'excessive-permissions' && f.severity === 'HIGH')).toBe(true);
  });

  it('flags /Users itself as HIGH', () => {
    const findings = scanPermissions(fs('/Users'));
    expect(findings.some(f => f.id === 'excessive-permissions' && f.severity === 'HIGH')).toBe(true);
  });

  it('still flags ~/.ssh as HIGH', () => {
    const findings = scanPermissions(fs('~/.ssh'));
    expect(findings.some(f => f.severity === 'HIGH')).toBe(true);
  });
});

describe('docker host access and the root home', () => {
  const grade = (command: string, args: string[]) =>
    scanPermissions({ name: 's', toolName: 't', configPath: '/c.json', command, args }).map(f => `${f.severity} ${f.id}`);

  it.each([
    [['run', '--privileged=true', 'img:1.0.0']],
    [['run', '--privileged=1', 'img:1.0.0']],
    [['run', '--mount', 'type=bind,source=/,target=/host', 'img:1.0.0']],
    [['run', '--mount=type=bind,src=/,dst=/host', 'img:1.0.0']],
  ])('is HIGH for docker %j', (args) => {
    expect(grade('docker', args)).toContain('HIGH excessive-permissions');
  });

  it.each([
    [['run', '--privileged=false', 'img:1.0.0']],
    [['run', '--mount', 'type=bind,source=/srv/data,target=/data', 'img:1.0.0']],
    [['run', '--mount', 'type=volume,source=cache,target=/', 'img:1.0.0']],
  ])('stays quiet for docker %j', (args) => {
    expect(grade('docker', args)).toEqual([]);
  });

  const files = (dir: string) => grade('npx', ['-y', '@modelcontextprotocol/server-filesystem', dir]);

  it('grades /root itself HIGH and a named folder under it like any home folder', () => {
    expect(files('/root')).toEqual(['HIGH excessive-permissions']);
    expect(files('/root/')).toEqual(['HIGH excessive-permissions']);
    expect(files('/root/project')).toEqual([]);
    expect(files('/home/alice')).toEqual(['HIGH excessive-permissions']);
  });
});
