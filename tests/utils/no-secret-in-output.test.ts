// A credential in a config must not come out of any report: not the terminal,
// JSON, SARIF, the CI file or an error line, whatever its format and place.
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { execa } from 'execa';
import { SECRET_PATTERNS } from '../../src/data/secret-patterns.js';

const CLI = path.resolve('./dist/index.js');
const hex = (n: number) => '9f3a7c1e5b'.repeat(20).slice(0, n);
const mix = (n: number) => 'q7RmK2vXz9Lp'.repeat(20).slice(0, n);
const up = (n: number) => 'Q7RMK2VXZ9LP'.repeat(20).slice(0, n);
const uuid = '3f2b9c1a-7d4e-4a2b-9c3d-5e6f7a8b9c0d';

// One sample per published format; the test below fails when a format has none.
const FORMATS: Record<string, string> = {
  'GitHub Token': `ghp_${mix(36)}`,
  'GitHub Fine-grained PAT': `github_pat_${mix(82)}`,
  'AWS Access Key ID': `AKIA${up(16)}`,
  'Stripe Secret Key': `sk_live_${mix(24)}`,
  'Stripe Restricted Key': `rk_live_${mix(24)}`,
  'Stripe Webhook Secret': `whsec_${mix(32)}`,
  'Stripe Publishable Key': `pk_live_${mix(24)}`,
  'Anthropic API Key': `sk-ant-${mix(40)}`,
  'OpenAI API Key': `sk-${mix(48)}`,
  'OpenAI Project Key': `sk-proj-${mix(48)}`,
  'Slack Bot Token': `xoxb-1234567890-${mix(24)}`,
  'Slack User Token': `xoxp-${mix(12)}-${mix(12)}-${mix(24)}`,
  'Google Cloud API Key': `AIza${mix(35)}`,
  'Google OAuth Client Secret': `GOCSPX-${mix(28)}`,
  'Supabase API Key': `sbp_${mix(34)}`,
  'JWT Token': `eyJ${mix(20)}.eyJ${mix(24)}.${mix(30)}`,
  'Vercel API Token': `v1.${mix(24)}`,
  'Azure Connection String': `AccountName=store1;AccountKey=${mix(86)}==`,
  'Twilio Account SID': `AC${hex(32)}`,
  'Twilio Auth Token': `SK${hex(32)}`,
  'SendGrid API Key': `SG.${mix(22)}.${mix(43)}`,
  'Datadog API Key': `ddapi_${hex(32)}`,
  'HuggingFace Token': `hf_${mix(34)}`,
  'Pinecone API Key': uuid,
  'Cohere API Key': `co_${mix(40)}`,
  'Replicate API Token': `r8_${mix(37)}`,
  'Mistral API Key': `msk_${mix(32)}`,
  'Groq API Key': `gsk_${mix(52)}`,
  'Deepseek API Key': `sk-${hex(32)}`,
  'Perplexity API Key': `pplx-${mix(48)}`,
  'Together AI API Key': hex(64),
  'GitLab Token': `glpat-${mix(20)}`,
  'NPM Token': `npm_${mix(36)}`,
  'PyPI Token': `pypi-${mix(40)}`,
  'Docker Hub Token': `dckr_pat_${mix(27)}`,
  'Cloudflare API Token': mix(40),
  'Heroku API Key': uuid,
  'Railway Token': mix(36),
  'DigitalOcean Token': `dop_v1_${hex(64)}`,
  'PlanetScale Token': `pscale_tkn_${mix(43)}`,
  'Neon Database Token': `db_${mix(32)}`,
  'Private Key': `-----BEGIN PRIVATE KEY-----\n${mix(64)}\n-----END PRIVATE KEY-----`,
  'Database URL with Credentials': `postgres://svc:${mix(18)}@db.prod.internal/app`,
  'xAI / Grok API Key': `xai-${mix(60)}`,
  'Cerebras API Key': `csk-${mix(60)}`,
  'Fireworks AI API Key': `fw_${mix(40)}`,
  'ElevenLabs API Key': `xi-api-key-${mix(32)}`,
  'Tavily API Key': `tvly-${mix(32)}`,
  'Resend API Key': `re_${mix(32)}`,
  'Linear API Key': `lin_api_${mix(40)}`,
  'Notion Integration Token': `secret_${mix(43)}`,
  'OpenAI Scoped Key': `sk-svcacct-${mix(48)}`,
  'OpenRouter API Key': `sk-or-v1-${hex(64)}`,
  'Slack App Token': `xapp-1-A0B1C2-123456-${hex(40)}`,
  'Slack Webhook URL': `https://hooks.slack.com/services/T000/B000/${mix(40)}`,
  'Telegram Bot Token': `123456789:AA${mix(33)}`,
  'Shopify Token': `shpat_${hex(32)}`,
  'Airtable Personal Access Token': `pat${mix(14)}.${hex(64)}`,
  'Atlassian API Token': `ATATT3${mix(110)}`,
  'Notion API Token': `ntn_12345678901${mix(35)}`,
  'HubSpot Private App Token': `pat-na1-${uuid}`,
  'Figma Token': `figd_${mix(42)}`,
  'Postman API Key': `PMAK-${hex(24)}-${hex(34)}`,
  'Grafana Token': `glsa_${mix(32)}_${hex(8)}`,
  'New Relic User Key': `NRAK-${up(27)}`,
  'Vault Token': `hvs.${mix(95)}`,
  'age Secret Key': `AGE-SECRET-KEY-1${'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L'.repeat(2).slice(0, 58)}`,
  'Databricks Token': `dapi${hex(32)}`,
  'GitLab Deploy or Runner Token': `gldt-${mix(20)}`,
  'Sentry Token': `sntryu_${hex(64)}`,
  'Pulumi Token': `pul-${hex(40)}`,
};
// Secrets with no published shape: only their name or place gives them away.
const OTHER: Record<string, string> = {
  'plain word password': 'sunflower',
  'mixed password': 'Tr0ub4dor&3x',
  'spaced passphrase': 'correct Horse 9 battery',
  'base64 PEM': Buffer.from(`-----BEGIN PRIVATE KEY-----\n${mix(64)}\n`).toString('base64'),
  'random token': 'aZ3$kP9!qW7@eR5#tY1^uI8*oL2&sD4%fG6',
  'password with separators': 'Zk4;mQ9,vB2&xW7 pL',
  'key that looks like a sample': `ghp_test123example${mix(26)}`,
  'password with a sample word in it': 'My-Example-Passw0rd-77q',
};

type Entry = Record<string, unknown>;
const PLACES: Array<[string, (s: string) => [string, Entry]]> = [
  ['argument after its flag', s => ['a', { command: 'node', args: ['server.js', '--token', s] }]],
  ['flag=value', s => ['a', { command: 'node', args: ['server.js', `--api-key=${s}`] }]],
  ['NAME=value', s => ['a', { command: 'docker', args: ['run', '-e', `DB_PASSWORD=${s}`, 'img:1.0.0'] }]],
  ['header argument', s => ['a', { command: 'npx', args: ['-y', 'mcp-remote@1.0.0', '--header', `Authorization: Bearer ${s}`] }]],
  ['URL query argument', s => ['a', { command: 'node', args: ['server.js', `--url=https://api.example.org/sse?token=${encodeURIComponent(s)}`] }]],
  ['URL password argument', s => ['a', { command: 'node', args: ['server.js', `https://svc:${encodeURIComponent(s)}@api.example.org/x`] }]],
  ['shell string', s => ['a', { command: 'sh', args: ['-c', `server --password '${s}' $(date)`] }]],
  ['shell substitution', s => ['a', { command: 'node', args: ['server.js', `--x=$(date) --secret ${s}`] }]],
  ['env value', s => ['a', { command: 'node', args: ['server.js'], env: { API_TOKEN: s } }]],
  ['command', s => ['a', { command: `run --token ${s}` }]],
  ['package version', s => ['a', { command: 'npx', args: ['--token', 'x', `srv@${s.replace(/\s/g, '')}`, '--api-key', s] }]],
  ['server url', s => ['a', { url: `http://svc:${encodeURIComponent(s)}@mcp.example.org/sse?api_key=${encodeURIComponent(s)}` }]],
  ['header value', s => ['a', { url: 'http://mcp.example.org/sse', headers: { Authorization: `Bearer ${s}` } }]],
  ['JSON argument', s => ['a', { command: 'node', args: ['server.js', '--config', JSON.stringify({ apiKey: s })] }]],
  ['server name', s => [`srv --token ${s}`, { command: 'node', args: ['server.js', '--token', s] }]],
];

// The forms a value could come out in.
const forms = (s: string) => [...new Set([s, encodeURIComponent(s), JSON.stringify(s).slice(1, -1), s.toLowerCase()])];

function entries(secrets: Record<string, string>): { servers: Record<string, Entry>; values: Array<[string, string]> } {
  const servers: Record<string, Entry> = {};
  const values: Array<[string, string]> = [];
  let n = 0;
  for (const [format, secret] of Object.entries(secrets)) {
    for (const [place, build] of PLACES) {
      const [name, entry] = build(secret);
      servers[`${name} ${n++}`] = entry;
      values.push([`${format} in ${place}`, secret]);
    }
  }
  return { servers, values };
}

it('has a sample for every published format', () => {
  expect(SECRET_PATTERNS.map(p => p.name).filter(n => !FORMATS[n])).toEqual([]);
  for (const p of SECRET_PATTERNS) expect(p.regex.test(FORMATS[p.name]), p.name).toBe(true);
});

describe('no report carries a credential', () => {
  let home: string;
  const outputs: Record<string, string> = {};
  const { servers, values } = entries({ ...FORMATS, ...OTHER });

  beforeAll(async () => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-mask-'));
    const config = path.join(home, 'mcp.json');
    fs.writeFileSync(config, JSON.stringify({ mcpServers: servers }));
    const run = (args: string[]) => execa('node', [CLI, ...args], { env: { HOME: home, MCP_SCAN_HOME: home }, reject: false, stdin: 'ignore' });
    const file = (name: string) => path.join(home, name);

    const terminal = await run(['scan', '--offline', '--verbose', '-c', config, '--sarif', file('out.sarif')]);
    const json = await run(['scan', '--offline', '--json', '-c', config]);
    const ci = await run(['ci', '--offline', '-c', config, '--output', file('ci.json')]);
    // ls, privacy and audit read the detected configs, not -c.
    fs.mkdirSync(file('.cursor'));
    fs.copyFileSync(config, path.join(home, '.cursor', 'mcp.json'));
    const list = await run(['ls']);
    const privacy = await run(['privacy', '--format', 'json']);
    const audit = await run(['audit', Object.keys(servers).find(n => n.startsWith('srv --token'))!]);
    const broken = file('broken.json');
    fs.writeFileSync(broken, `{"mcpServers":{"a":{"env":{"API_TOKEN":"${FORMATS['GitHub Token']}" "x"}}}}`);
    const error = await run(['scan', '--offline', '-c', broken]);

    outputs.terminal = terminal.stdout + terminal.stderr;
    outputs.json = json.stdout + json.stderr;
    outputs.sarif = fs.readFileSync(file('out.sarif'), 'utf8');
    outputs.ciFile = fs.readFileSync(file('ci.json'), 'utf8') + ci.stderr;
    outputs.error = error.stdout + error.stderr;
    outputs.listing = list.stdout + list.stderr;
    outputs.privacy = privacy.stdout + privacy.stderr;
    outputs.audit = audit.stdout + audit.stderr;
    for (const name of ['audit.log', 'fingerprints.json']) {
      if (fs.existsSync(file(name))) outputs[name] = fs.readFileSync(file(name), 'utf8');
    }
  }, 120000);
  afterAll(() => fs.rmSync(home, { recursive: true, force: true }));

  it('scanned every entry', () => {
    const report = JSON.parse(outputs.json);
    expect(report.results.length).toBe(Object.keys(servers).length);
    expect(outputs.sarif.length).toBeGreaterThan(1000);
    expect(outputs.error.length).toBeGreaterThan(0);
    expect(outputs.listing).toContain('[redacted]');
    expect(outputs.privacy).toContain('[redacted]');
    expect(outputs.audit).toContain('Audit complete');
  });

  it.each(['terminal', 'json', 'sarif', 'ciFile', 'error', 'listing', 'privacy', 'audit'])('%s output holds no full value', (name) => {
    const leaks = values.flatMap(([where, secret]) => forms(secret).some(f => outputs[name].includes(f)) ? [where] : []);
    expect(leaks).toEqual([]);
  });

  it('keeps the audit files free of them too', () => {
    const log = outputs['audit.log'] ?? '';
    const leaks = values.flatMap(([where, secret]) => log.includes(secret) ? [`${where}: ${log.slice(log.indexOf(secret) - 60, log.indexOf(secret) + 20)}`] : []);
    expect(leaks.slice(0, 3)).toEqual([]);
  });
});

it('does not call a secret change-free: the baseline still sees it', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-scan-mask-'));
  vi.stubEnv('MCP_SCAN_HOME', dir);
  try {
    const { runScan } = await import('../../src/commands/scan.js');
    const config = path.join(dir, 'mcp.json');
    const write = (token: string) => fs.writeFileSync(config, JSON.stringify({ mcpServers: { s: { command: 'node', args: ['s.js', '--token', token] } } }));
    write(FORMATS['GitHub Token']);
    await runScan({ config, silent: true, offline: true });
    write(FORMATS['NPM Token']);
    const report = await runScan({ config, silent: true, offline: true });
    expect(report.results[0].findings.map(f => f.id)).toContain('server-mutation');
    expect(JSON.stringify(report)).not.toContain(FORMATS['NPM Token']);
  } finally {
    vi.unstubAllEnvs();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}, 60000);

it('masks log, warning and error lines', async () => {
  const { logger } = await import('../../src/utils/logger.js');
  const seen: string[] = [];
  const spies = (['log', 'error'] as const).map(m => vi.spyOn(console, m).mockImplementation((...a) => { seen.push(a.join(' ')); }));
  logger.isSilent = false;
  logger.isVerbose = true;
  for (const secret of [FORMATS['GitHub Token'], FORMATS['JWT Token']]) {
    logger.warn(`Failed for srv@${secret}`);
    logger.error(`bad --token ${secret}`);
    logger.info(`https://u:${secret}@h.example`);
    logger.detail(`Bearer ${secret}`);
    expect(seen.join('\n')).not.toContain(secret);
  }
  logger.isVerbose = false;
  spies.forEach(s => s.mockRestore());
  expect(seen).toHaveLength(8);
});
