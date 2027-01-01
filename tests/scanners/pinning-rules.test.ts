import { describe, it, expect } from 'vitest';
import { scanPinning } from '../../src/scanners/package-scanner.js';

const grade = (command: string, ...args: string[]) =>
  scanPinning({ name: 'test', toolName: 't', configPath: 'p', command, args }).map(f => f.severity);

const SHA = 'a'.repeat(40);
const DIGEST = 'sha256:' + 'b'.repeat(64);

describe('pinning by rule from the version text', () => {
  it.each([
    ['npx', 'srv@1.2.3'], ['npx', 'srv@v1.2.3'], ['npx', 'srv@=1.2.3'], ['npx', 'srv@1.2.3-beta.1+build.5'],
    ['uvx', 'srv==1.2.3'], ['uvx', 'srv@1.2.3'], ['uvx', 'srv===2024.1'], ['uvx', 'srv[cli]==0.4'],
    ['npx', `github:o/r#${SHA}`], ['uvx', `--from=git+https://github.com/o/r@${SHA}`, 'tool'],
    ['npx', '-y', './dist/server.js'],
    ['uvx', `--from=git+https://github.com/o/r@${SHA}#subdirectory=server`, 'tool'],
  ])('passes %s %s', (command, ...args) => {
    expect(grade(command, ...args)).toEqual([]);
  });

  it.each([
    ['npx', 'srv@latest'], ['npx', 'srv@*'], ['npx', 'srv@1.x'], ['npx', 'srv@1.2.X'], ['npx', 'srv@1'],
    ['npx', 'srv@1.2'], ['npx', 'srv@^1.2.3'], ['npx', 'srv@~1.2.3'], ['npx', 'srv@>=1.0.0'],
    ['npx', 'srv@1.0.0 || 2.0.0'], ['npx', 'srv@1.0.0 - 2.0.0'],
    ['uvx', 'srv>=1.0'], ['uvx', 'srv~=1.4'], ['uvx', 'srv==1.*'], ['uvx', 'srv>=1,<2'], ['uvx', 'srv@latest'],
    ['npx', 'github:o/r'], ['npx', 'github:o/r#main'], ['npx', 'github:o/r#v1.0.0'], ['npx', 'github:o/r#abc1234'],
    ['uvx', '--from', 'git+https://github.com/o/r', 'tool'], ['uvx', '--from', 'git+https://github.com/o/r@main', 'tool'],
    ['pnpm', 'dlx', 'srv@^2.0.0'], ['bunx', 'srv@latest'], ['deno', 'run', 'npm:srv@^1'],
  ])('grades HIGH: %s %s', (command, ...args) => {
    expect(grade(command, ...args)).toEqual(['HIGH']);
  });

  it.each([
    ['npx', 'srv'], ['bunx', 'srv'], ['yarn', 'dlx', 'srv'], ['uvx', 'srv'], ['pipx', 'run', 'srv'],
    ['npx', 'srv@next'], ['npx', 'srv@beta'], ['docker', 'run', 'img:${TAG}'], ['uvx', 'srv==${VERSION}'],
  ])('keeps a missing version or dist-tag MEDIUM: %s %s', (command, ...args) => {
    expect(grade(command, ...args)).toEqual(['MEDIUM']);
  });

  it('grades unpinned --with installs beside a pinned tool', () => {
    expect(grade('uvx', '--from', 'tool==1.0.0', '--with', 'extra>=1', 'tool')).toEqual(['HIGH']);
    expect(grade('uv', 'run', '--with', 'extra', 'server.py')).toEqual(['MEDIUM']);
  });

  it.each([
    `img@${DIGEST}`, `img:latest@${DIGEST}`, 'img:1.2.3', 'img:v0.31.0-alpine', 'img:2024-06-01', 'img:20240601', 'img:sha-1a2b3c4',
  ])('passes the image %s', image => {
    expect(grade('docker', 'run', '-i', '--rm', image)).toEqual([]);
  });

  it.each(['img:latest', 'img:main', 'img:stable', 'img:alpine', 'img:1', 'img:v2', 'img:1.4', 'img:16-alpine', 'img:2.x'])(
    'grades the floating image tag %s HIGH', image => {
      expect(grade('docker', 'run', image)).toEqual(['HIGH']);
    });

  it('grades an untagged image like a missing version', () => {
    expect(grade('docker', 'run', '-i', '--rm', 'mcp/fetch')).toEqual(['MEDIUM']);
  });

  it('grades behind a shell', () => {
    expect(grade('sh', '-c', 'npx -y srv@latest')).toEqual(['HIGH']);
  });
});
