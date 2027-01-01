import { describe, it, expect } from 'vitest';
import { scanTyposquat } from '../../src/scanners/typosquat-scanner.js';
import { POPULAR_NPM_PACKAGES, POPULAR_PYPI_PACKAGES } from '../../src/data/popular-packages.js';

const flagged = (command: string, ...args: string[]) =>
  scanTyposquat({ name: 'test', toolName: 't', configPath: 'p', command, args }).length > 0;

describe('misspelled names: full name, edits scaled by length, every launcher', () => {
  it.each([
    ['npx', '@modelcontextprotocol/server-filesytem'],
    ['npx', '@modelcontextprotocol/sever-memory'],
    ['npx', '@modelcontextprotoco/server-github'],
    ['npx', '@modelcontexprotocol/server-github'],
    ['npx', '@model-context-protocol/server-github'],
    ['npx', '@modelcontextprotocol-tools/server-github'],
    ['npx', 'modelcontextprotocol-server-github'],
    ['npx', 'server-filesystem'],
    ['npx', '@playwrigth/mcp'],
    ['npx', 'mcp-server-gti'],
    ['npx', '@modelcontextprotocol/server-tie@2025.3.0'],
    ['bunx', 'mcp-server-ftch'],
    ['uvx', 'mcp-sever-fetch'],
    ['uvx', 'mcp-server-fecth==1.0.0'],
    ['pipx', 'run', 'mcp-server-gitt'],
    ['pnpm', 'dlx', 'firecrwal-mcp@1.0.0'],
    ['yarn', 'dlx', 'todoist-mpc'],
    ['deno', 'run', '-A', 'npm:@modelcontextprotocol/server-memroy@1.0.0'],
    ['sh', '-c', 'npx -y @modelcontextprotocol/server-githb'],
    ['uv', 'run', '--with', 'mcp-sever-fetch', 'x.py'],
  ])('flags %s %s', (command, ...args) => {
    expect(flagged(command, ...args)).toBe(true);
  });

  // Published packages, or ordinary private names, that only resemble another.
  it.each([
    ['npx', '@modelcontextprotocol/server-gitlab'],
    ['npx', '@modelcontextprotocol/server-github'],
    ['npx', '@playwright/mcp'],
    ['npx', '@upstash/context7-mcp'],
    ['npx', '@mycorp/server-github'],
    ['npx', '@acme/mcp-server-git'],
    ['npx', 'mcp-remote'],
    ['uvx', 'mcp-server-time'],
    ['uvx', 'mcp-server-git'],
    ['uvx', 'mcp_server_fetch'],
    ['uvx', 'mcp[cli]'],
    ['uvx', 'fastmcp'],
    ['npx', 'mcp-server-aws'],
    ['npx', 'mcp-server-map'],
    ['npx', 'mcp-server-reddit'],
    ['npx', 'mysql-mcp-server'],
    ['npx', 'mssql-mcp'],
    ['npx', 'my-internal-mcp'],
    ['uv', 'run', '--with', 'requests', '--with', 'httpx', 'x.py'],
  ])('passes %s %s', (command, ...args) => {
    expect(flagged(command, ...args)).toBe(false);
  });

  it('never flags a package on its own trust list', () => {
    expect(POPULAR_NPM_PACKAGES.length).toBeGreaterThan(500);
    expect(POPULAR_PYPI_PACKAGES.length).toBeGreaterThan(20);
    expect(POPULAR_NPM_PACKAGES.filter(n => flagged('npx', '-y', n))).toEqual([]);
    expect(POPULAR_PYPI_PACKAGES.filter(n => flagged('uvx', n))).toEqual([]);
  });
});

describe('a misspelled installed bin', () => {
  it('is judged by its file name, wherever it is installed', () => {
    expect(flagged('/home/a/.local/bin/mcp-server-ftch')).toBe(true);
    expect(flagged('/home/a/.local/bin/mcp-server-fetch')).toBe(false);
    expect(flagged('/usr/local/bin/node', 'server.js')).toBe(false);
  });
});
