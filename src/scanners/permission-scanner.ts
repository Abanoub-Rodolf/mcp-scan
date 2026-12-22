import { ResolvedServer } from '../types/config.js';
import { Finding } from '../types/scan-result.js';

const DANGEROUS_PATHS = ['/', '/etc', '/var', '/usr'];
const SENSITIVE_PATHS = ['.ssh', '.aws', '.gnupg', '.env', '.kube', '.docker', '.npmrc', '.netrc', '.config', 'credentials', 'id_rsa', 'id_ed25519'];
const BROAD_PATHS = ['/Users', '/home', '/root'];

export function scanPermissions(server: ResolvedServer): Finding[] {
  const findings: Finding[] = [];

  if (!server.args) return findings;

  // Docker launches (TQ-S-03 ticket 2): a privileged container or a mount of
  // the host root filesystem hands the server the whole machine.
  const bareCommand = (server.command || '').split(/[\\/]/).pop()!.replace(/\.(cmd|exe|bat|ps1)$/i, '').toLowerCase();
  if (bareCommand === 'docker') {
    const args = (Array.isArray(server.args) ? server.args : []).filter((a): a is string => typeof a === 'string');
    const reasons: string[] = [];
    if (args.includes('--privileged')) reasons.push('--privileged');
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if ((a === '-v' || a === '--volume') && i + 1 < args.length && args[i + 1].split(':')[0] === '/') {
        reasons.push(`host root mount '${args[i + 1]}'`);
      } else if (a.startsWith('--volume=') && a.slice('--volume='.length).split(':')[0] === '/') {
        reasons.push(`host root mount '${a.slice('--volume='.length)}'`);
      } else if (a.startsWith('-v/') && a.slice(2).split(':')[0] === '/') {
        reasons.push(`host root mount '${a.slice(2)}'`);
      }
    }
    if (reasons.length > 0) {
      findings.push({
        id: 'excessive-permissions',
        severity: 'HIGH',
        description: `Docker launch grants excessive host access (${[...new Set(reasons)].join(', ')}).`,
        fixRecommendation: 'Drop --privileged and mount only the specific host directories the server needs.',
        fixable: false,
      });
    }
  }

  for (const arg of server.args) {
    if (typeof arg !== 'string') continue;
    // Strip --flag=/path prefixes so '--dir=/etc' is evaluated like '/etc'.
    const value = arg.startsWith('-') ? (arg.includes('=') ? arg.split('=').pop()! : '') : arg;
    if (!value) continue;

    if (SENSITIVE_PATHS.some(p => value.includes(p))) {
        findings.push({
            id: 'excessive-permissions',
            severity: 'HIGH',
            description: `Server requests access to sensitive path: '${value}'.`,
            fixRecommendation: `Restrict access to a specific, non-sensitive directory.`,
            fixable: false
        });
    } else if (DANGEROUS_PATHS.some(p => value === p || value.startsWith(p + '/'))) {
      // Exact match missed '/etc/passwd', '/usr/bin', '/var/log' and
      // prefixed forms like --dir=/; anything under those roots is
      // equally dangerous.
      findings.push({
        id: 'excessive-permissions',
        severity: 'HIGH',
        description: `Server requests access to dangerous path: '${value}'.`,
        fixRecommendation: `Restrict access to a specific, non-sensitive directory.`,
        fixable: false
      });
    } else if (value === '~' || value === '~/' || /^~[^/]+$/.test(value)) {
      // TQ-S-03 ticket 3: the bare home directory, unlike a named folder
      // under it. "~" used to prefix-match every "~/..." path at HIGH.
      findings.push({
        id: 'excessive-permissions',
        severity: 'HIGH',
        description: `Server requests access to the home directory: '${value}'.`,
        fixRecommendation: `Restrict access to a specific, non-sensitive directory.`,
        fixable: false
      });
    } else if (value.startsWith('~/')) {
      const segments = value.slice(2).split('/').filter(Boolean);
      if (segments.length === 1) {
        findings.push({
          id: 'broad-filesystem-access',
          severity: 'MEDIUM',
          description: `Server requests broad filesystem access: '${value}'.`,
          fixRecommendation: `Restrict access to a narrower project directory.`,
          fixable: false
        });
      }
      // Two or more named segments (~/projects/alpha) is a scoped folder.
    } else if (BROAD_PATHS.some(p => value.startsWith(p) && value.split('/').length <= 3)) {
      // A bare home directory (/Users/<user>) or its parent is the whole
      // account, so it grades with the dangerous paths, not below them.
      findings.push({
        id: 'excessive-permissions',
        severity: 'HIGH',
        description: `Server requests broad filesystem access: '${value}'.`,
        fixRecommendation: `Restrict access to a narrower project directory.`,
        fixable: false
      });
    }
  }

  return findings;
}
