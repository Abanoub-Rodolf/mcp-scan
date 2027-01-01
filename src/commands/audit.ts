import fs from 'fs';
import os from 'os';
import { runScan } from './scan.js';
import { scanPackageDeep } from '../scanners/package-scanner.js';
import { printReport } from '../utils/reporter.js';
import { createSpinner } from '../utils/spinner.js';
import { detectTools } from '../config/detector.js';
import { parseConfig, extractServers } from '../config/parser.js';
import { maskReport, maskText, secretsIn } from '../utils/mask.js';
import { readAuditLog } from '../utils/audit-logger.js';
import Table from 'cli-table3';
import chalk from 'chalk';
import { logger } from '../utils/logger.js';
import { recalcSeverityCounts } from '../utils/severity-tally.js';
import { EXIT_FINDINGS } from '../utils/exit-codes.js';

export async function runAudit(serverName?: string) {
  if (!serverName) {
    showAuditHistory();
    return;
  }

  const spinner = createSpinner(`Deep auditing server '${maskText(serverName)}'...`).start();

  const tools = await detectTools({ fs, os, process });
  let targetServer = null;

  for (const tool of tools) {
    if (!tool.exists) continue;
    const config = parseConfig(tool.configPath);
    if (!config) continue;
    
    const servers = extractServers(tool.name, tool.configPath, config);
    const found = servers.find(s => s.name === serverName);
    if (found) {
      targetServer = found;
      break;
    }
  }

  if (!targetServer) {
    spinner.fail(`Server '${maskText(serverName)}' not found in any detected configs.`);
    process.exitCode = 1;
    return;
  }

  // Run normal scan first for this specific server
  const baseReport = await runScan({ silent: true });
  // The report shows names masked, so look the server up the same way.
  const shown = maskText(serverName, secretsIn(targetServer));
  const serverResult = baseReport.results.find(r => r.serverName === serverName || r.serverName === shown);

  if (!serverResult) {
     spinner.fail(`Failed to analyze server '${maskText(serverName)}'.`);
     process.exitCode = 1;
     return;
  }

  // Run deep checks
  spinner.text = `Checking registry health for '${maskText(serverName)}'...`;
  // Use the audited server's own result - baseReport.results[0] was the
  // first scanned server, which could be a different one entirely (and
  // crashed when the scan produced zero results).
  const deepFindings = await scanPackageDeep(targetServer, serverResult.findings.some(f => f.description.includes('offline')));
  
  serverResult.findings.push(...deepFindings);
  recalcSeverityCounts(baseReport);

  spinner.succeed(`Audit complete for '${maskText(serverName)}'`);

  // The deep checks ran after the report was masked.
  printReport(maskReport({
    ...baseReport,
    results: [serverResult],
    totalScanned: 1
  }, [targetServer]));

  if (baseReport.criticalCount > 0 || baseReport.highCount > 0) {
    process.exitCode = EXIT_FINDINGS;
  }
}

function showAuditHistory() {
  const entries = readAuditLog(20);
  
  if (entries.length === 0) {
    logger.info('No scan history found.');
    return;
  }

  logger.brand('Recent Scan History:');
  
  const table = new Table({
    head: ['Timestamp', 'Servers', 'Findings (C/H/M/L)', 'Duration'],
    style: { head: ['cyan'] }
  });

  for (const entry of entries) {
    const findings = entry.findings;
    const findingsStr = [
      chalk.red(findings.critical),
      chalk.hex('#F0883E')(findings.high),
      chalk.yellow(findings.medium),
      chalk.gray(findings.low)
    ].join('/');

    table.push([
      new Date(entry.timestamp).toLocaleString(),
      entry.scannedCount,
      findingsStr,
      `${entry.durationMs}ms`
    ]);
  }

  logger.log(table.toString());
  logger.detail(`Last 20 scans shown. Full log at ~/.mcp-scan/audit.log`);
}
