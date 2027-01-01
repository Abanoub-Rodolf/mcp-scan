import { ResolvedServer } from '../types/config.js';
import { Finding } from '../types/scan-result.js';
import { OFFICIAL_SERVERS, TRUSTED_COMMUNITY_SERVERS } from '../data/official-servers.js';
import { POPULAR_NPM_PACKAGES, POPULAR_PYPI_PACKAGES } from '../data/popular-packages.js';
import { launchedPackages, isRunner, Ecosystem } from '../utils/launch-spec.js';
import { findLookalike } from '../utils/lookalike.js';
import { launcher } from '../utils/npm-args.js';

const CURATED = [...OFFICIAL_SERVERS, ...TRUSTED_COMMUNITY_SERVERS];
// PyPI treats "-", "_" and "." as the same character.
const pypiName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, '-');

const NPM_TRUSTED = new Set([...CURATED, ...POPULAR_NPM_PACKAGES]);
const PYPI_TRUSTED = new Set([...CURATED, ...POPULAR_PYPI_PACKAGES].map(pypiName));
const ALL_TRUSTED = new Set([...NPM_TRUSTED, ...PYPI_TRUSTED]);

export function scanTyposquat(server: ResolvedServer): Finding[] {
  const launched = launchedPackages(server.command, server.args)
    .filter(p => p.ecosystem !== 'oci' && p.ecosystem !== 'git')
    .map(p => ({ name: p.name, ecosystem: p.ecosystem as Ecosystem | 'bin' }));
  // A command that is no package runner may itself be a misspelled installed bin.
  if (launched.length === 0 && server.command && !isRunner(server.command)) launched.push({ name: launcher(server.command), ecosystem: 'bin' });
  const names = new Map(launched.map(p => [p.name, p.ecosystem]));
  return [...names].flatMap(([name, ecosystem]) => gradeName(name, ecosystem));
}

function gradeName(packageName: string, ecosystem: Ecosystem | 'bin'): Finding[] {
  const trusted = ecosystem === 'pypi' ? PYPI_TRUSTED : ecosystem === 'bin' ? ALL_TRUSTED : NPM_TRUSTED;
  const name = ecosystem === 'pypi' ? pypiName(packageName) : packageName;
  // npm and PyPI refuse longer names, and comparing one would take minutes.
  if (trusted.has(name) || name.length > 214) return [];
  const match = findLookalike(name, trusted);
  if (!match) return [];
  return [{
    id: 'typosquat-detection',
    severity: 'HIGH',
    description: `Package '${packageName}' looks suspiciously like trusted server '${match.target}' (${match.reason}).`,
    fixRecommendation: `Verify you meant to install this package and not '${match.target}'.`,
    fixable: false,
  }];
}
