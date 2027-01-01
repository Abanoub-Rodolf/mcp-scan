import { ResolvedServer } from '../types/config.js';
import { Finding } from '../types/scan-result.js';
import { SECRET_PATTERNS } from '../data/secret-patterns.js';
import { CLIENT_VARS, stripClientVars } from '../utils/client-vars.js';
import { launcher } from '../utils/npm-args.js';
import { splitCommandLine, takesLine } from '../utils/launch-wrappers.js';
import {
  isPlaceholderValue, isPlaceholderPassword, isReference, isSecretName, looksSecret, namedValue,
  keyValuePassword, basicAuthPassword, pemText, isEmptyPem, entropyBits, querySecret, isPlainPassword, plainAssignments,
} from '../utils/secret-values.js';

// Entropy-detection calibration: values at least this long are checked,
// and only flagged above this Shannon bits-per-character.
const MIN_ENTROPY_VALUE_LENGTH = 20;
const MIN_ENTROPY_BITS_PER_CHAR = 4.5;

// Exact-match weak username/password fields for dev hosts. Substring matching
// is too loose (real passwords may contain "password").
const WEAK_CREDENTIAL_WORDS = new Set([
  'changeme', 'change_me', 'change-me', 'changeit', 'changethis',
  'password', 'pass', 'admin', 'root', 'test', 'guest', 'secret',
  '123456', 'letmein', 'qwerty', 'user', 'demo', 'sample', 'default',
  'foo', 'bar', 'postgres', 'mysql',
]);

// Hosts that indicate a local/dev/template config rather than a reachable
// live database. Combined with a weak credential field below, this is what
// tells "postgres://user:changeme@localhost/db" apart from a real leaked
// connection string.
const DEV_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1', 'host', 'hostname', 'db', 'database']);

// Path fragments that suggest a config is a test fixture, template, or
// documentation sample rather than a real deployed config. This LOWERS
// confidence (severity is downgraded one notch) but never grants immunity:
// a real credential committed under examples/ still fires CRITICAL.
const FIXTURE_PATH_REGEX = /(^|[\\/])(tests?|fixtures?|examples?|docs)([\\/]|$)|\.(template|sample|example|disabled)(\.|$)/i;

/**
 * Extracts user/password/host from a "scheme://user:pass@host" value, if
 * present. Mirrors the shape of the 'Database URL with Credentials' pattern
 * but with capture groups, since SECRET_PATTERNS only stores a bare regex.
 */
function extractDbCredentials(value: string): { user: string; password: string; host: string } | null {
  const match = value.match(/[a-zA-Z][a-zA-Z0-9+.-]{0,40}:\/\/([^:@/\s]{0,256}):([^@/\s]{1,1024})@([^/\s]+)/);
  if (!match) return null;
  return { user: match[1], password: match[2], host: match[3] };
}

function isWeakDbCredential(host: string, password: string, user: string): boolean {
  const hostname = host.split(':')[0].toLowerCase();
  const isDevHost = DEV_HOSTS.has(hostname) || hostname.endsWith('.local');
  const isWeakPassword = WEAK_CREDENTIAL_WORDS.has(password.toLowerCase()) || password.length < 12;
  if (isDevHost && isWeakPassword) return true;
  // A placeholder-shaped password or username is weak regardless of host
  // (e.g. "your-api-key" on a real-looking prod hostname is still a template).
  if (isPlaceholderPassword(password) || isPlaceholderValue(user)) return true;
  return false;
}

/**
 * Checks if a string looks like a UUID or other common high-entropy non-secrets.
 */
function isExemptFromEntropy(str: string): boolean {
  // UUID pattern
  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (uuidRegex.test(str)) return true;
  
  // Base64 padded short strings often have high entropy but might not be secrets
  // We already have a length check (20+), so this is less of an issue.
  
  return false;
}

export function scanSecrets(server: ResolvedServer): Finding[] {
  const findings: Finding[] = [];
  
  const scanValue = (value: unknown, source: string, key?: string) => {
    // Config files can carry non-string values (numbers, booleans, objects);
    // a single malformed entry must not abort the whole scan.
    if (typeof value !== 'string') return;
    if (value.length === 0) return;

    // 1. Check for environment variable references (e.g., ${VAR} or $VAR or %VAR%)
    const windowsEnvRef = value.match(/^%([A-Z0-9_]+)%$/i);
    if (windowsEnvRef) {
      const varName = windowsEnvRef[1];
      if (!(varName in process.env) && !(varName.toUpperCase() in process.env)) {
        findings.push({
          id: 'missing-referenced-env-var',
          severity: 'MEDIUM',
          description: `Windows-style environment variable reference '%${varName}%' found in ${source}${key ? ` '${key}'` : ''}, but it is not set in the system.`,
          fixRecommendation: `Ensure '${varName}' is set in your environment before running the AI tool.`,
        });
      }
      return;
    }

    const envRefMatch = value.match(/^\$\{([A-Z0-9_]+)\}$|^\$([A-Z0-9_]+)$/i);
    if (envRefMatch) {
      const varName = envRefMatch[1] || envRefMatch[2];
      if (!CLIENT_VARS.has(varName) && !(varName in process.env) && !(varName.toUpperCase() in process.env)) {
        findings.push({
          id: 'missing-referenced-env-var',
          severity: 'MEDIUM',
          description: `Environment variable reference '${varName}' found in ${source}${key ? ` '${key}'` : ''}, but it is not set in the system.`,
          fixRecommendation: `Ensure '${varName}' is set in your environment before running the AI tool.`,
        });
      }
      return;
    }

    // No format, password or connection string fits in seven characters, and a
    // long shell line has hundreds of thousands of such words.
    if (value.length < 8) return;

    // Also match against the percent-decoded form so %XX-obfuscated keys
    // are still caught (e.g. sk%5Ftest%5F...).
    let decoded: string | null = null;
    try {
      decoded = decodeURIComponent(value);
    } catch (_e) {
      decoded = null;
    }

    // 2. Check for hardcoded secret patterns
    let foundPattern = false;
    for (const pattern of SECRET_PATTERNS) {
      if (pattern.keyContext) {
        // Prefix-less formats need a credential-ish key name to be credible;
        // args have no key, so bare formats are never matched there.
        if (!key || !pattern.keyContext.test(key)) continue;
      }
      if (pattern.regex.test(value) || (decoded !== null && pattern.regex.test(decoded))) {
        // The 'Database URL with Credentials' pattern only checks structural
        // shape (scheme://user:pass@host); it says nothing about whether the
        // credential is real. Extract the fields and require the password to
        // look like an actual secret before treating this as CRITICAL.
        if (pattern.name === 'Database URL with Credentials') {
          const creds = extractDbCredentials(value) || (decoded !== null ? extractDbCredentials(decoded) : null);
          if (creds && isWeakDbCredential(creds.host, creds.password, creds.user)) {
            foundPattern = true; // matched shape, but confirmed placeholder: don't fall through to entropy either
            break;
          }
        } else if (pattern.name === 'Private Key' ? isEmptyPem(value)
          : isPlaceholderValue(value) || (decoded !== null && isPlaceholderValue(decoded))) {
          // Vendor doc examples (AWS's AKIA...EXAMPLE) and fabricated test
          // tokens (ghp_test123...) match the format regex but are not real.
          foundPattern = true;
          break;
        }

        const inFixturePath = FIXTURE_PATH_REGEX.test(server.configPath || '');
        findings.push({
          id: 'exposed-secret',
          severity: inFixturePath ? 'HIGH' : 'CRITICAL',
          description: `Exposed ${pattern.name} in ${source}${key ? ` '${key}'` : ''}.${inFixturePath ? ' Path suggests a test fixture or example. Verify before treating it as a live credential.' : ''}`,
          fixRecommendation: `Move the secret to a secure environment variable and reference it instead (e.g., \${${key || 'VAR_NAME'}}).`,
          fixable: true,
          remediationConfidence: inFixturePath ? 60 : 99
        });
        foundPattern = true;
        break;
      }
    }

    // Credentials that need reading, not only matching.
    if (!foundPattern) {
      const pem = pemText(value);
      const password = keyValuePassword(value) ?? basicAuthPassword(value);
      const name = pem && !isEmptyPem(pem) ? 'Private Key'
        : password && !isPlaceholderPassword(password) ? 'password in a connection string or Basic credential' : null;
      if (name) {
        findings.push({
          id: 'exposed-secret',
          severity: FIXTURE_PATH_REGEX.test(server.configPath || '') ? 'HIGH' : 'CRITICAL',
          description: `Exposed ${name} in ${source}${key ? ` '${key}'` : ''}.`,
          fixRecommendation: 'Move the secret to a secure environment variable and reference it instead.',
          fixable: true,
        });
        foundPattern = true;
      }
    }

    const parameter = foundPattern ? null : querySecret(value);
    if (parameter) {
      findings.push({
        id: 'exposed-secret',
        severity: 'HIGH',
        description: `Hardcoded '${parameter}' value in the URL query of ${source}.`,
        fixRecommendation: 'Send the secret in a header read from an environment variable instead.',
        fixable: true,
      });
      foundPattern = true;
    }

    // 3. Entropy-based detection (if no pattern matched)
    // A client-expanded prefix is a path, not key material: grade the rest.
    const graded = stripClientVars(value);
    if (!foundPattern && (isPlaceholderValue(graded) || isReference(graded))) return;
    if (!foundPattern && graded.length >= MIN_ENTROPY_VALUE_LENGTH) {
      const entropy = entropyBits(graded);
      if (entropy > MIN_ENTROPY_BITS_PER_CHAR && !isExemptFromEntropy(graded)) {
        // TQ-S-03 ticket 4: a bare high-entropy value is ambiguous on its
        // own, but nobody names a benign variable AWS_SECRET_ACCESS_KEY.
        // Credential-like key names remove the ambiguity, so grade HIGH.
        const credentialKey = !!key && isSecretName(key);
        findings.push({
          id: 'high-entropy-value',
          severity: credentialKey ? 'HIGH' : 'MEDIUM',
          description: `High-entropy string (${entropy.toFixed(2)} bits/char) detected in ${source}${key ? ` '${key}'` : ''}. This might be an undocumented secret.`,
          fixRecommendation: 'Check whether this value is a sensitive credential. If so, move it to an environment variable.'
        });
        return;
      }
    }

    if (!foundPattern && key && isSecretName(key) && (looksSecret(graded) || isPlainPassword(key, graded))) {
      findings.push({
        id: 'exposed-secret',
        severity: 'HIGH',
        description: `Hardcoded value under the credential name '${key}' in ${source}.`,
        fixRecommendation: 'Move the secret to a secure environment variable and reference it instead.',
        fixable: true,
      });
    }
  };

  // Scan environment variables
  if (server.env) {
    for (const [key, value] of Object.entries(server.env)) {
      scanValue(value, 'environment variable', key);
    }
  }

  // Scan HTTP headers: remote servers carry auth here, not in env
  if (server.headers) {
    for (const [key, value] of Object.entries(server.headers)) {
      if (typeof value === 'string') {
        scanValue(value, 'header', key);
      }
    }
  }

  // Scan URL credentials (e.g. https://user:pass@host) when present
  if (server.url) {
    scanValue(server.url, 'server url');
  }

  // Scan arguments. An argument has no key of its own, so the name comes from
  // "--flag=v", "NAME=v", "Header: v" or the flag before it. Shell strings are
  // split first, so an assignment inside "sh -c" is seen too.
  const argsArray = server.args ? (Array.isArray(server.args) ? server.args : Object.values(server.args)) : [];
  const texts = argsArray.filter((a: unknown): a is string => typeof a === 'string');
  const shell = [server.command ?? '', ...texts].some(takesLine);
  const quoting = launcher(server.command) === 'cmd' ? 'cmd' : 'posix';
  // A whole command line may also stand in "command" itself.
  const line = typeof server.command === 'string' && /\s/.test(server.command) ? splitCommandLine(server.command, 'field').flat() : [];
  const words = [...line, ...texts.flatMap(a => (shell && /\s/.test(a) ? plainAssignments(splitCommandLine(a, quoting).flat()) : [a]))];
  for (let i = 0; i < words.length; i++) {
    const before = findings.length;
    scanValue(words[i], 'argument');
    if (findings.some((f, n) => n >= before && f.severity !== 'MEDIUM')) continue;
    const named = namedValue(words[i])
      ?? (/^--?[A-Za-z]/.test(words[i - 1] ?? '') && !words[i].startsWith('-') ? { key: words[i - 1], value: words[i] } : null);
    if (!named || !isSecretName(named.key)) continue;
    const found = findings.length;
    scanValue(named.value, 'argument', named.key.replace(/^-+/, ''));
    // The named reading replaces the anonymous "high entropy" note.
    if (findings.length > found) findings.splice(before, found - before);
  }

  return findings;
}
