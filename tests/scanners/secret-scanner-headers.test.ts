import { describe, it, expect } from 'vitest';
import { scanSecrets } from '../../src/scanners/secret-scanner.js';

// Remote MCP servers carry credentials in HTTP headers, not env. The same
// token shapes that flag CRITICAL in env must flag in headers too.
describe('Secret Scanner headers', () => {
  it('should detect a GitHub token in an Authorization header', () => {
    const findings = scanSecrets({
      name: 'test', toolName: 't', configPath: 'p', url: 'https://mcp.invalid',
      headers: { Authorization: 'Bearer ghp_' + 'abcdefghijklmnopqrstuvwxyz1234567890' }
    });
    const secret = findings.find(f => f.id === 'exposed-secret');
    expect(secret).toBeDefined();
    expect(secret!.description).toContain('Authorization');
  });

  it('should detect an AWS key in an X-Api-Key header', () => {
    const findings = scanSecrets({
      name: 'test', toolName: 't', configPath: 'p', url: 'https://mcp.invalid',
      headers: { 'X-Api-Key': 'AKIA' + 'QWRTPZMNBVCXKLHG' }
    });
    expect(findings.some(f => f.id === 'exposed-secret')).toBe(true);
  });

  it('should not flag clean headers', () => {
    const findings = scanSecrets({
      name: 'test', toolName: 't', configPath: 'p', url: 'https://mcp.invalid',
      headers: { Authorization: 'Bearer not-a-real-token', 'X-Trace-Id': 'abc-123' }
    });
    expect(findings.filter(f => f.id === 'exposed-secret')).toHaveLength(0);
  });
});
