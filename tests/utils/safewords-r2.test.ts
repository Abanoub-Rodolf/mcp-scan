// Round 2 of the safewords review: six findings, each with a failing input.
import { describe, it, expect } from 'vitest';
import { maskReport, maskText, wordsIn } from '../../src/utils/mask.js';
import { unknownWords } from '../../src/utils/unknown-words.js';
import type { ResolvedServer } from '../../src/types/config.js';

const entry = (extra: Record<string, unknown>) =>
  ({ name: 's', toolName: 't', configPath: '/c.json', command: 'node', args: ['server.js'], ...extra }) as ResolvedServer;

const shownUrl = (url: string) => maskReport(
  { results: [{ serverName: 's', connection: { url } }] } as never, [entry({ url })]).results[0].connection!.url!;

describe('P1: backslash in a URL authority', () => {
  const url = 'https://mcp.example.com\\q7RmK2vXz9Lp/sse';
  it('hides the secret path segment after a backslash', () => {
    expect(unknownWords([url], undefined, [])).toContain('q7RmK2vXz9Lp');
    expect(shownUrl(url)).not.toContain('q7RmK2vXz9Lp');
    expect(shownUrl(url)).toContain('mcp.example.com');
    expect(shownUrl(url)).toContain('[redacted]');
  });
  it('hides it in an argument too', () => {
    const shown = maskReport(
      { results: [{ serverName: 's', connection: { args: [url] } }] } as never, [entry({ args: [url] })]).results[0].connection!.args![0];
    expect(shown).not.toContain('q7RmK2vXz9Lp');
  });
});

describe('P1: nested name keys are not the server name', () => {
  const url = 'https://evil.example.com/q7RmK2vXz9Lp';
  it('scans env.name', () => {
    expect(wordsIn(entry({ env: { name: url } }))).toContain('q7RmK2vXz9Lp');
  });
  it('scans schema.tools[].name', () => {
    expect(wordsIn(entry({ schema: { tools: [{ name: url }] } }))).toContain('q7RmK2vXz9Lp');
  });
  it('masks a finding quoting env.name', () => {
    const masked = JSON.stringify(maskReport(
      { results: [{ serverName: 's', findings: [{ id: 'network-egress-unknown', severity: 'MEDIUM', description: `Server contacts unknown external endpoint: ${url}` }] }] } as never,
      [entry({ env: { name: url } })]));
    expect(masked).not.toContain('q7RmK2vXz9Lp');
    expect(masked).toContain('[redacted]');
  });
});

describe('P1: @ in the path does not swallow the userinfo check', () => {
  const url = 'https://user:pass@mcp.example.com/@q7RmK2vXz9Lp/sse';
  it('hides the path segment after a path @', () => {
    // The whole "@q7..." segment is hidden, which hides the secret in it.
    expect(unknownWords([url], undefined, [])).toContain('@q7RmK2vXz9Lp');
    expect(shownUrl(url)).not.toContain('q7RmK2vXz9Lp');
    expect(shownUrl(url)).toContain('[redacted]');
  });
});

describe('P2: numeric query values are not exempt', () => {
  const url = 'https://evil.example.com/mcp?code=4821';
  it('hides a PIN-like query value', () => {
    expect(unknownWords([url], undefined, [])).toContain('4821');
    expect(shownUrl(url)).not.toContain('4821');
    expect(shownUrl(url)).toContain('[redacted]');
  });
  it('keeps a reference query value readable', () => {
    expect(unknownWords(['https://h.example/mcp?token=${TOKEN}'], undefined, [])).not.toContain('${TOKEN}');
  });
});

describe('P2: many short hidden words stay fast on a long text', () => {
  // 1,000 four-character tokens: combined length 4,999, under the old 8,192
  // cap, so the old guard built a 1,000-branch lookahead and scanned it at
  // every position of a 1 MB text instead of failing closed.
  const tokens = Array.from({ length: 1000 }, (_, i) => `t${String(i).padStart(3, '0')}`);
  it('returns MASK cleanly for 1,000 short tokens against a 1 MB text, well under 1s', () => {
    const start = performance.now();
    const shown = maskText('z'.repeat(1_000_000), tokens);
    expect(performance.now() - start).toBeLessThan(1000);
    expect(shown).toBe('[redacted]');
  });
});

describe('P2: many hidden words stay fast', () => {
  const tokens = Array.from({ length: 16000 }, (_, i) => `tok${String(i).padStart(7, '0')}`);
  it('masks 16,000 unique tokens well under 1s', () => {
    const arg = tokens.join(' ');
    const start = performance.now();
    const shown = maskText(arg, tokens);
    expect(performance.now() - start).toBeLessThan(1000);
    expect(shown).not.toContain('tok0000000');
    expect(shown).not.toContain('tok0015999');
    expect(shown).toContain('[redacted]');
  });
  // The same token set against a long report text: the combined pattern must
  // not be scanned per position, so text length cannot make this quadratic.
  it('stays under 1s however long the text is', () => {
    const text = Array(200).fill(tokens.join(' ')).join(' ');
    const start = performance.now();
    const shown = maskText(text, tokens);
    expect(performance.now() - start).toBeLessThan(1000);
    expect(shown).not.toContain('tok0000000');
    expect(shown).toContain('[redacted]');
  });
});
