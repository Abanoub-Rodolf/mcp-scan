import { describe, it, expect } from 'vitest';
import fs from 'fs';
import path from 'path';
import { generateSbom, generateSpdx } from '../../src/utils/sbom-generator.js';
import { ScanReport } from '../../src/types/scan-result.js';

// When a report carries no version, SBOMs must stamp the actual package
// version, not a stale hardcoded fallback.
const pkgVersion = JSON.parse(
  fs.readFileSync(path.resolve('./package.json'), 'utf8')
).version as string;

function emptyReport(): ScanReport {
  return {
    results: [],
    totalScanned: 0,
    criticalCount: 0,
    highCount: 0,
    mediumCount: 0,
    lowCount: 0,
    infoCount: 0,
    totalDurationMs: 0,
    version: undefined,
  };
}

describe('SBOM tool version fallback', () => {
  it('CycloneDX stamps the package version when report version is unset', async () => {
    const bom = await generateSbom(emptyReport());
    expect(bom.metadata.tools[0].version).toBe(pkgVersion);
  });

  it('SPDX stamps the package version when report version is unset', () => {
    const spdx = generateSpdx(emptyReport());
    expect(spdx).toContain(`Creator: Tool: mcp-scan-${pkgVersion}`);
  });

  it('explicit report version still wins', async () => {
    const report = emptyReport();
    report.version = '9.9.9';
    const bom = await generateSbom(report);
    expect(bom.metadata.tools[0].version).toBe('9.9.9');
  });
});
