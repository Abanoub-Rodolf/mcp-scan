import Table from 'cli-table3';
import fs from 'fs';
import os from 'os';
import { detectTools } from '../config/detector.js';
import { parseConfig, extractServers } from '../config/parser.js';
import { logger } from '../utils/logger.js';
import { ResolvedServer } from '../types/config.js';
import { maskText, secretsIn, wordsIn } from '../utils/mask.js';

export async function runLs() {
  const tools = await detectTools({ fs, os, process });
  
  const table = new Table({
    head: ['Tool', 'Server Name', 'Command / URL', 'Status', 'Args', 'Env Vars'],
    style: { head: ['cyan'] }
  });

  let totalCount = 0;
  // A secret of one server may be quoted in another's row, so rows are masked
  // with what all of them hold.
  const rows: Array<{ tool: string; server: ResolvedServer }> = [];

  for (const tool of tools) {
    if (!tool.exists) continue;
    const config = parseConfig(tool.configPath);
    if (!config) continue;

    for (const server of extractServers(tool.name, tool.configPath, config)) rows.push({ tool: tool.name, server });
  }

  const known = rows.flatMap(r => secretsIn(r.server));
  const unknown = rows.flatMap(r => wordsIn(r.server));
  for (const { tool, server } of rows) {
    table.push([
      tool,
      maskText(server.name, known),
      maskText(server.url || server.command || '', known, unknown),
      server.disabled ? 'Disabled' : 'Active',
      server.args?.length || 0,
      Object.keys(server.env || {}).length
    ]);
    totalCount++;
  }

  logger.log(table.toString());
  logger.brand(`Total servers detected: ${totalCount}`);
}
