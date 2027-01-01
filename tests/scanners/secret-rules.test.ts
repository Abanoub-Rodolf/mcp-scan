import { describe, it, expect } from 'vitest';
import { scanSecrets } from '../../src/scanners/secret-scanner.js';
import { McpServerEntry } from '../../src/types/config.js';

const alarm = (entry: McpServerEntry) =>
  scanSecrets({ name: 'test', toolName: 't', configPath: 'p', ...entry })
    .some(f => f.severity === 'CRITICAL' || f.severity === 'HIGH');

// Every value is made up and built from parts, so no scanner of this repo
// reads the file itself as a leak.
const r = (chars: string, n: number) => chars.repeat(Math.ceil(n / chars.length)).slice(0, n);
const HEX = '9f2c4b7a1e8d6305';
const MIX = 'aZ3kQ9mW7pL2xV5n';
const pem = (kind: string) => `-----BEGIN ${kind}PRIVATE KEY-----\n${r(MIX, 120)}\n-----END ${kind}PRIVATE KEY-----`;
const basic = (pair: string) => `Basic ${Buffer.from(pair).toString('base64')}`;

describe('secret rules', () => {
  it.each<[string, McpServerEntry]>([
    ['postgres argument', { args: ['postgresql://app:Vq8rTz2Lm4Xp@db.internal.acme.io:5432/prod'] }],
    ['redis with password only', { env: { REDIS_URL: 'redis://:Vq8rTz2Lm4Xp@cache.acme.io:6379' } }],
    ['mongodb+srv', { args: ['--uri=mongodb+srv://svc:Vq8rTz2Lm4Xp@c0.mongodb.net/db'] }],
    ['basic auth in a URL', { url: 'https://admin:Vq8rTz2Lm4Xp@mcp.acme.io/sse' }],
    ['ADO connection string', { env: { DB: 'Server=sql.acme.io;Database=p;User Id=app;Password=Vq8rTz2Lm4Xp;' } }],
    ['libpq key=value', { args: ['host=pg.acme.io user=app password=Vq8rTz2Lm4Xp dbname=p'] }],
    ['Basic header', { headers: { Authorization: basic('svc:Vq8rTz2Lm4Xp') } }],
    ['PEM RSA', { env: { KEY: pem('RSA ') } }],
    ['PEM encrypted', { env: { KEY: pem('ENCRYPTED ') } }],
    ['PEM as base64', { env: { KEY_B64: Buffer.from(pem('')).toString('base64') } }],
    ['OpenAI project key', { args: [`sk-proj-${r(MIX, 40)}_${r(MIX, 40)}`] }],
    ['Slack bot token', { env: { T: `xoxb-1234567890-1234567890-${r(MIX, 24)}` } }],
    ['Slack app token', { env: { T: `xapp-1-A0123456789-1234567890123-${r(HEX, 64)}` } }],
    ['Slack webhook', { args: [`https://hooks.slack.com/services/T0ABCDEFG/B0ABCDEFG/${r(MIX, 24)}`] }],
    ['Telegram bot', { env: { TELEGRAM_BOT: `123456789:AA${r(MIX, 33)}` } }],
    ['Shopify', { env: { T: `shpat_${r(HEX, 32)}` } }],
    ['Airtable PAT', { env: { T: `pat${r(MIX, 14)}.${r(HEX, 64)}` } }],
    ['Atlassian', { env: { T: `ATATT3${r(MIX, 186)}` } }],
    ['Notion', { env: { T: `ntn_12345678901${r(MIX, 35)}` } }],
    ['HubSpot private app', { env: { T: 'pat-na1-1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d' } }],
    ['Figma', { env: { T: `figd_${r(MIX, 40)}` } }],
    ['OpenRouter', { env: { T: `sk-or-v1-${r(HEX, 64)}` } }],
    ['Postman', { env: { T: `PMAK-${r(HEX, 24)}-${r(HEX, 34)}` } }],
    ['Grafana service account', { env: { T: `glsa_${r(MIX, 32)}_${r(HEX, 8)}` } }],
    ['New Relic user key', { env: { T: `NRAK-${r('A1B2C3D4E5', 27)}` } }],
    ['Vault', { env: { T: `hvs.${r(MIX, 95)}` } }],
    ['age', { env: { T: `AGE-SECRET-KEY-1${r('QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L', 58)}` } }],
    ['Databricks', { env: { T: `dapi${r(HEX, 32)}` } }],
    ['GitLab deploy token', { env: { T: `gldt-${r(MIX, 20)}` } }],
    ['hex key under API_KEY', { env: { ACME_API_KEY: r(HEX, 32) } }],
    ['password under PASSWORD', { env: { DB_PASSWORD: 'Vq8#rTz2!Lm4' } }],
    ['password under _PASS', { env: { SMTP_PASS: 'hunter2-Zeta-91' } }],
    ['--api-key value', { args: ['--api-key', r(HEX, 32)] }],
    ['--token=value', { args: [`--token=${r(HEX, 40)}`] }],
    ['docker -e NAME=value', { command: 'docker', args: ['run', '-e', `SERVICE_TOKEN=${r(HEX, 32)}`, 'img'] }],
    ['--header Authorization', { args: ['--header', `Authorization: Bearer ${r(HEX, 40)}`] }],
    ['a key in a URL query', { url: `https://mcp.acme.io/sse?api_key=${r(HEX, 32)}` }],
    ['a token in a URL argument', { args: [`https://mcp.acme.io/sse?token=${r(HEX, 32)}`] }],
    ['inside sh -c', { command: 'sh', args: ['-c', `API_KEY=${r(HEX, 32)} npx -y srv@1.0.0`] }],
  ])('flags %s', (_label, entry) => {
    expect(alarm(entry)).toBe(true);
  });

  it.each<[string, McpServerEntry]>([
    ['env reference in a URL', { args: ['postgresql://app:${DB_PASSWORD}@db.acme.io/prod'] }],
    ['shell reference in a URL', { args: ['postgres://app:$PGPASS@db.acme.io/prod'] }],
    ['angle placeholder', { args: ['postgresql://<user>:<password>@<host>:5432/db'] }],
    ['word placeholder', { args: ['postgresql://user:password@host.docker.internal:5432/mydb'] }],
    ['your- placeholder', { env: { DATABASE_URL: 'postgres://user:your_password@prod.acme.io/db' } }],
    ['stars', { env: { DATABASE_URL: 'postgres://app:****@prod.acme.io/db' } }],
    ['URL without a password', { url: 'https://git@github.com/o/r' }],
    ['ADO reference', { env: { DB: 'Server=s;User Id=a;Password=${PW};' } }],
    ['Basic reference', { headers: { Authorization: 'Basic ${AUTH}' } }],
    ['VS Code input', { headers: { Authorization: 'Bearer ${input:github_token}' } }],
    ['Bearer placeholder', { headers: { Authorization: 'Bearer <YOUR_TOKEN>' } }],
    ['xxx key', { env: { API_KEY: 'sk-xxxxxxxxxxxxxxxxxxxxxxxx' } }],
    ['your key', { env: { API_KEY: 'your_api_key_here' } }],
    ['upper placeholder', { env: { GITHUB_TOKEN: 'YOUR_GITHUB_PERSONAL_ACCESS_TOKEN' } }],
    ['ellipsis', { env: { GITHUB_TOKEN: 'ghp_...' } }],
    ['words only', { env: { CLIENT_SECRET: 'paste-the-client-secret' } }],
    ['docs AWS key', { env: { AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE' } }],
    ['docs AWS secret', { env: { AWS_SECRET_ACCESS_KEY: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' } }],
    ['PEM placeholder', { env: { KEY: '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----' } }],
    ['token limit', { env: { MAX_TOKENS: '128000' } }],
    ['token file', { env: { TOKEN_FILE: '/home/a/.config/app/Token9.json' } }],
    ['token URL', { env: { OAUTH_TOKEN_URL: 'https://login.acme.io/oauth2/v2.0/token' } }],
    ['password flag without value', { args: ['--token', '--verbose'] }],
    ['secret name', { env: { SECRET_NAME: 'prod/db/Main-2024' } }],
    ['auth mode', { env: { AUTH_TYPE: 'oauth2' } }],
    ['key id', { env: { KMS_KEY_ID: '1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d' } }],
    ['sort key', { env: { SORT_KEY: 'createdAt-2024' } }],
    ['op reference', { env: { API_KEY: 'op://Private/Acme/credential1' } }],
    ['image digest', { command: 'docker', args: ['run', `img@sha256:${r(HEX, 64)}`] }],
    ['commit pin', { args: ['--from', `git+https://github.com/o/r@${r(HEX, 40)}`, 'tool'] }],
    ['counting digits', { env: { API_KEY: 'sk-1234567890' } }],
    ['a my- stand-in', { env: { JWT_SECRET: 'my-secret-key-123' } }],
    ['a switch before a package', { args: ['--no-auth', 'mcp-server@1.2.3'] }],
    ['a scoped package after a switch', { args: ['--disable-auth', '@acme/server-x@2.0.0'] }],
    ['an auth server address', { args: ['--auth-server', 'localhost:3000'] }],
    ['a token audience', { args: ['--token-audience', 'api.v2.acme.io'] }],
    ['a secret manager', { env: { SECRET_MANAGER: 'aws-sm-v2' } }],
    ['a token issuer', { env: { TOKEN_ISSUER: 'issuer.acme.io:443' } }],
    ['a query without a key', { url: 'https://mcp.acme.io/sse?session_name=9f2c4b7a' }],
    ['package spec', { command: 'npx', args: ['-y', '@acme/auth-server@1.2.3'] }],
  ])('passes %s', (_label, entry) => {
    expect(alarm(entry)).toBe(false);
  });
});

describe('stand-in and plain word passwords', () => {
  const grade = (env: Record<string, string>) =>
    scanSecrets({ name: 's', toolName: 't', configPath: '/c.json', command: 'node', args: [], env }).map(f => f.severity);

  it.each(['MyPassword1!', 'Password123!', 'Passw0rd!', 'P@ssw0rd', 'your_password_1', 'Secret123', 'changeme123!'])(
    'passes the stand-in %s', (value) => {
      expect(grade({ DB_PASSWORD: value })).toEqual([]);
    });

  it.each([['PASSWORD', 'sunflower'], ['DB_PASSWORD', 'correct-horse'], ['MYSQL_PWD', 'Bluebird']])(
    'is HIGH for the plain word under %s', (key, value) => {
      expect(grade({ [key]: value })).toEqual(['HIGH']);
    });

  it.each([['PASSWORD_AUTH', 'disabled'], ['PASSWORD', 'keychain'], ['API_TOKEN', 'optional'], ['AUTH_PASSWORD', 'required'], ['DB_PASSWORD', '${DB_PASSWORD}']])(
    'stays quiet for the setting %s=%s', (key, value) => {
      expect(grade({ [key]: value }).filter(s => s !== 'MEDIUM')).toEqual([]);
    });
});
