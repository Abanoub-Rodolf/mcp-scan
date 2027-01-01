import path from 'path';
import { ResolvedServer } from '../types/config.js';
import { Finding } from '../types/scan-result.js';
import { launcher } from '../utils/npm-args.js';
import { unwrapCommands } from '../utils/launch-wrappers.js';
import { splitBundle } from '../utils/launch-runners.js';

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

// -v /host:/inside written as one word, other short flags in front or not.
const attachedVolume = (arg: string) => /^(?:--volume=|-[itdPq]*v=?(?=[/~]))([\s\S]*)$/.exec(arg)?.[1];

// --mount type=bind,source=/,... A named volume or tmpfs is not a host folder.
const mountsRoot = (spec: string) => {
  const fields = spec.split(',');
  return !fields.some(f => f === 'type=volume' || f === 'type=tmpfs') && fields.some(f => /^(source|src)=/.test(f) && isRoot(f.slice(f.indexOf('=') + 1)));
};

export function scanPermissions(server: ResolvedServer): Finding[] {
  const findings: Finding[] = [];

  const written = server.args ?? [];

  // Docker launches (TQ-S-03 ticket 2): a privileged container or a mount of
  // the host root filesystem hands the server the whole machine.
  const containers = unwrapCommands(server.command, written).filter(via => ['docker', 'podman'].includes(launcher(via.command)));
  for (const via of containers) {
    const args = via.args.flatMap(splitBundle);
    const reasons: string[] = [];
    if (args.some(a => /^--privileged(=(true|t|1))?$/i.test(a))) reasons.push('--privileged');
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      const volume = a === '-v' || a === '--volume' ? args[i + 1] : attachedVolume(a);
      if (volume !== undefined && isRoot(volume.split(':')[0])) {
        reasons.push(`host root mount '${volume}'`);
      } else if (a === '--mount' && mountsRoot(args[i + 1] ?? '')) {
        reasons.push(`host root mount '${args[i + 1]}'`);
      } else if (a.startsWith('--mount=') && mountsRoot(a.slice('--mount='.length))) {
        reasons.push(`host root mount '${a.slice('--mount='.length)}'`);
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

  for (const arg of written) {
    if (typeof arg !== 'string') continue;
    // Strip --flag=/path prefixes so '--dir=/etc' is evaluated like '/etc'.
    // A --mount spec is graded by its source. A root source has its own finding.
    const mounted = /(?:^|,|^--mount=)(?:source|src)=([^,]*)/.exec(arg)?.[1];
    if (mounted !== undefined && arg.includes(',') && isRoot(mounted)) continue;
    const raw = mounted !== undefined && arg.includes(',') ? mounted
      : attachedVolume(arg) ?? (arg.startsWith('-') ? (arg.includes('=') ? arg.split('=').pop()! : '') : arg);
    if (!raw) continue;
    const whole = clean(raw);
    // "host:container[:mode]" is graded by the folder on this machine.
    // A volume name, a variable and a Windows drive are host sides too.
    const source = containers.length > 0 ? raw.replace(/(?<=.):\/[^:]*(:[\w,]+)?$/, '') : /^[/~]/.test(raw) ? raw.split(':')[0] : raw;
    const value = source === raw || isRoot(source) ? whole : clean(source);

    // Where a folder appears inside a container says nothing about this machine.
    const graded = containers.length > 0 ? value : whole;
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
    } else if (value === '/root' || BROAD_PATHS.some(p => value.startsWith(p) && value.split('/').length <= 3)) {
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
