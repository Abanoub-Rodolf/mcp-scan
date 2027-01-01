import path from 'path';
import { ResolvedServer } from '../types/config.js';
import { Finding } from '../types/scan-result.js';
import { launcher } from '../utils/npm-args.js';
import { unwrapCommands } from '../utils/launch-wrappers.js';
import { dockerCommand, splitBundle } from '../utils/launch-runners.js';

const DANGEROUS_PATHS = ['/', '/etc', '/var', '/usr'];
const SENSITIVE_PATHS = ['.ssh', '.aws', '.gnupg', '.env', '.kube', '.docker', '.npmrc', '.netrc', '.config', 'credentials', 'id_rsa', 'id_ed25519'];
// /root is itself a home folder, so only it counts, not what is named under it.
const BROAD_PATHS = ['/Users', '/home'];

// The one spelling every rule compares: no "//", ".", ".." or trailing slash.
// "~/.." climbs out of the home folder, so it grades as the home folder.
function clean(written: string): string {
  const out = path.posix.normalize(written).replace(/(?<=.)\/$/, '');
  return written.startsWith('~') && !out.startsWith('~') ? '~' : out;
}
const isRoot = (source: string) => source !== '' && clean(source) === '/';

// The folders of this machine a docker or podman launch hands over. Every other
// path in it lies inside the container and says nothing about this machine.
function hostFolders(given: string[]): string[] {
  const inside = dockerCommand(given);
  const all = given.flatMap(splitBundle);
  const args = inside ? all.slice(0, all.length - inside.rest.length) : all;
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const volume = a === '-v' || a === '--volume' ? args[++i] : /^(?:--volume=|-[itdPq]*v=?)([\s\S]+)$/.exec(a)?.[1];
    if (volume !== undefined) {
      // "C:\x:/y", "${HOME:-/x}:/y" and "/x:/y:ro" end before the container
      // side. Without one, docker makes an empty volume of its own.
      const host = /^(?:[A-Za-z]:(?=[\\/]))?(?:\$\{[^}]*\}|[^:])*/.exec(volume)![0];
      if (volume[host.length] === ':') out.push(host);
      continue;
    }
    const mount = a === '--mount' ? args[++i] : a.startsWith('--mount=') ? a.slice('--mount='.length) : undefined;
    const fields = mount?.split(',') ?? [];
    if (fields.some(f => f === 'type=volume' || f === 'type=tmpfs')) continue;
    for (const f of fields) if (/^(source|src)=/.test(f)) out.push(f.slice(f.indexOf('=') + 1));
  }
  return out;
}

export function scanPermissions(server: ResolvedServer): Finding[] {
  const findings: Finding[] = [];
  const containers = unwrapCommands(server.command, server.args).filter(via => ['docker', 'podman'].includes(launcher(via.command)));
  const mounted = new Set(containers.flatMap(via => hostFolders(via.args)));

  // Docker launches (TQ-S-03 ticket 2): a privileged container or a mount of
  // the host root filesystem hands the server the whole machine.
  const reasons = [...mounted].filter(isRoot).map(folder => `host root mount '${folder}'`);
  if (containers.some(via => via.args.some(a => /^--privileged(=(true|t|1))?$/i.test(a)))) reasons.unshift('--privileged');
  if (reasons.length > 0) {
    findings.push({
      id: 'excessive-permissions',
      severity: 'HIGH',
      description: `Docker launch grants excessive host access (${reasons.join(', ')}).`,
      fixRecommendation: 'Drop --privileged and mount only the specific host directories the server needs.',
      fixable: false,
    });
  }

  // Strip --flag=/path prefixes so '--dir=/etc' is evaluated like '/etc'.
  const folders = containers.length > 0 ? [...mounted].filter(f => !isRoot(f))
    : (server.args ?? []).filter(a => typeof a === 'string').map(a => (a.startsWith('-') ? (a.includes('=') ? a.split('=').pop()! : '') : a));
  for (const raw of folders) {
    if (!raw) continue;
    const graded = clean(raw);
    // "host:container[:mode]" of some other tool: the folder on this machine.
    const source = /^[/~]/.test(raw) ? raw.split(':')[0] : raw;
    const value = source === raw || isRoot(source) ? graded : clean(source);

    if (SENSITIVE_PATHS.some(p => graded.includes(p))) {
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
    } else if (value === '~' || /^~[^/]+$/.test(value)) {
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
    } else if (value === '/root' || BROAD_PATHS.some(p => (value === p || value.startsWith(`${p}/`)) && value.split('/').length <= 3)) {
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
