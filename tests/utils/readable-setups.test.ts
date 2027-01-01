// What a person still reads in a report of an ordinary setup: the package, the
// host, the flags and the folders. User info and unknown words are gone.
import { describe, it, expect } from 'vitest';
import { maskReport } from '../../src/utils/mask.js';
import type { ResolvedServer } from '../../src/types/config.js';

const line = (entry: Partial<ResolvedServer>) => {
  const server = { name: 's', toolName: 't', configPath: '/c.json', ...entry } as ResolvedServer;
  const connection = { command: server.command, args: server.args, url: server.url };
  const shown = maskReport({ results: [{ serverName: 's', connection }] } as never, [server]).results[0].connection!;
  return [shown.command, ...(shown.args ?? []), shown.url].filter(Boolean).join(' ');
};

describe('an ordinary setup stays readable', () => {
  it.each<[Partial<ResolvedServer>, string]>([
    [{ command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@2026.7.10', '/Users/alice/Documents', '/Users/alice/projects/web-app'] },
      'npx -y @modelcontextprotocol/server-filesystem@2026.7.10 /Users/alice/Documents /Users/alice/projects/web-app'],
    [{ command: 'docker', args: ['run', '-i', '--rm', '-e', 'GITHUB_PERSONAL_ACCESS_TOKEN', 'ghcr.io/github/github-mcp-server'], env: { GITHUB_PERSONAL_ACCESS_TOKEN: 'q7RmK2vXz9Lpq7RmK2vX' } },
      'docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server'],
    [{ command: 'uvx', args: ['mcp-server-git', '--repository', '/Users/alice/code/shop'] },
      'uvx mcp-server-git --repository /Users/alice/code/shop'],
    [{ url: 'https://mcp.linear.app/sse' }, 'https://mcp.linear.app/sse'],
    [{ url: 'https://api.example.com/mcp/v1', headers: { Authorization: 'Bearer ${TOKEN}' } }, 'https://api.example.com/mcp/v1'],
    [{ command: 'npx', args: ['-y', 'mcp-remote@0.1.29', 'https://mcp.notion.com/mcp', '--header', 'Authorization:${AUTH_HEADER}'], env: { AUTH_HEADER: 'Bearer abcdef123456' } },
      'npx -y mcp-remote@0.1.29 https://mcp.notion.com/mcp --header Authorization:${AUTH_HEADER}'],
    [{ command: 'uvx', args: ['mcp-server-sqlite', '--db-path', '/Users/alice/test.db'] },
      'uvx mcp-server-sqlite --db-path /Users/alice/test.db'],
    [{ command: 'node', args: ['/opt/mcp/servers/weather/build/index.js', '--port', '8080', '--verbose'] },
      'node /opt/mcp/servers/weather/build/index.js --port 8080 --verbose'],
    [{ command: 'bash', args: ['-c', 'cd /srv/app && npx -y @playwright/mcp@latest --headless'] },
      'bash -c cd /srv/app && npx -y @playwright/mcp@latest --headless'],
    [{ command: 'cmd', args: ['/c', 'npx', '-y', '@modelcontextprotocol/server-memory', 'C:\\Users\\alice\\Documents'] },
      'cmd /c npx -y @modelcontextprotocol/server-memory C:\\Users\\alice\\Documents'],
    [{ command: 'npx', args: ['-y', '@modelcontextprotocol/server-postgres', 'postgresql://reader:s3cretpw@localhost:5432/analytics'] },
      'npx -y @modelcontextprotocol/server-postgres postgresql://[redacted]:[redacted]@localhost:5432/analytics'],
    [{ command: 'docker', args: ['run', '-i', '--rm', '--mount', 'type=bind,src=/Users/alice/notes,dst=/data,ro', '-p', '3000:3000', 'mcp/filesystem:1.0.0', '/data'] },
      'docker run -i --rm --mount type=bind,src=/Users/alice/notes,dst=/data,ro -p 3000:3000 mcp/filesystem:1.0.0 /data'],
    [{ command: '/usr/local/bin/python3', args: ['-m', 'mcp_server_time', '--local-timezone=Europe/Budapest', '--allowed-hosts', 'localhost,127.0.0.1'] },
      '/usr/local/bin/python3 -m mcp_server_time --local-timezone=Europe/Budapest --allowed-hosts localhost,127.0.0.1'],
  ])('%j', (entry, expected) => {
    expect(line(entry)).toBe(expected);
  });
});
