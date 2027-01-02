import * as core from '@actions/core';
import { runScan } from '../../src/lib.js';
import { SEVERITY_ORDER, isSeverity } from '../../src/types/severity.js';
import path from 'path';
import { readFileSync } from 'fs';

async function run() {
  try {
    const configPath = core.getInput('config');
    const severity = core.getInput('severity') || 'high';
    const severityKey = severity.toUpperCase();
    if (!isSeverity(severityKey)) {
      core.setFailed(`Invalid severity '${severity}'. Valid values: critical, high, medium, low, info.`);
      return;
    }
    const failOnFindings = core.getInput('fail-on-findings') === 'true';
    const sarifOutput = core.getInput('sarif-output') || 'mcp-scan-results.sarif';

    const pkgUrl = new URL('../../package.json', import.meta.url);
    const pkg = JSON.parse(readFileSync(pkgUrl, 'utf8'));

    core.info(`Running mcp-scan v${pkg.version}...`);

    const options: any = {
      silent: true,
      severity: severity,
      version: pkg.version,
      sarif: sarifOutput
    };

    if (configPath) {
      options.config = configPath;
      core.info(`Using config: ${configPath}`);
    }

    const report = await runScan(options);

    core.setOutput('findings-count', report.results.reduce((acc, r) => acc + r.findings.length, 0));
    core.setOutput('critical-count', report.criticalCount);
    core.setOutput('high-count', report.highCount);
    core.setOutput('medium-count', report.mediumCount);
    core.setOutput('low-count', report.lowCount);
    core.setOutput('info-count', report.infoCount);

    if (sarifOutput) {
      const resolvedSarifPath = path.resolve(process.cwd(), sarifOutput);
      core.info(`SARIF report written to ${resolvedSarifPath}`);
      core.setOutput('sarif-path', resolvedSarifPath);
    }

    core.info(`Scan complete. ${report.criticalCount} critical, ${report.highCount} high findings.`);

    if (failOnFindings) {
      const threshold = SEVERITY_ORDER[severityKey];
      const counts = [
        ['CRITICAL', report.criticalCount],
        ['HIGH', report.highCount],
        ['MEDIUM', report.mediumCount],
        ['LOW', report.lowCount],
        ['INFO', report.infoCount],
      ] as const;
      const failing = counts.filter(([level, count]) => count > 0 && SEVERITY_ORDER[level] >= threshold);
      const failingCount = failing.reduce((acc, [, count]) => acc + count, 0);
      if (failingCount > 0) {
        const detail = failing.map(([level, count]) => `${count} ${level.toLowerCase()}`).join(', ');
        core.setFailed(`Scan failed with ${failingCount} finding${failingCount === 1 ? '' : 's'} at or above ${severityKey.toLowerCase()}: ${detail}.`);
      }
    }

  } catch (error: any) {
    core.setFailed(error.message);
  }
}

run();
