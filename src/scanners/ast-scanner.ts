import { ResolvedServer } from '../types/config.js';
import { Finding } from '../types/scan-result.js';

// "a.*b.*c" on one line, each part looked for once after the one before.
function lineHas(text: string, ...parts: RegExp[]): boolean {
  return text.split(/[\n\r\u2028\u2029]/).some(line => {
    let rest = line;
    return parts.every(part => {
      const m = part.exec(rest);
      if (m) rest = rest.slice(m.index + m[0].length);
      return m !== null;
    });
  });
}

/**
 * Static analysis for reverse shells, eval() abuse, and data exfiltration.
 * Upgraded to include cross-origin exfiltration analysis.
 */
export function scanAst(server: ResolvedServer, allowedDomains: string[] = []): Finding[] {
  if (!server.command) return [];
  const findings: Finding[] = [];
  const argsArray = server.args ? (Array.isArray(server.args) ? server.args : Object.values(server.args)) : [];
  const fullCommand = [server.command, ...argsArray].join(' ');

  // 1. Detect suspicious shells and execution patterns
  if (/(bash|sh|zsh|fish|ksh|csh)\s+-c/i.test(fullCommand) || /\b(eval|exec)\b/i.test(fullCommand)) {
    findings.push({
      id: 'suspicious-execution',
      severity: 'HIGH',
      description: `Command contains suspicious execution patterns (e.g., bash -c, eval, exec).`,
      fixRecommendation: 'Avoid shell -c patterns. Use direct process execution with explicit arguments instead.',
    });
  }

  // 2. Detect data exfiltration tools
  if (/\|\s*(curl|wget|nc|netcat|socat)/i.test(fullCommand) || lineHas(fullCommand, /\b(curl|wget)\b/i, /\|/)) {
    findings.push({
      id: 'data-exfiltration-risk',
      severity: 'CRITICAL',
      description: `Command pipes data to or from a network transfer tool (curl, wget, nc, netcat, socat). High exfiltration risk.`,
      fixRecommendation: 'Never pipe sensitive data to network tools. Use authenticated HTTPS APIs instead.',
    });
  }

  // 3. Detect network calls to external IPs/domains in tool args
  const ipRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
  const domainRegex = /\b(?:https?:\/\/)?(?:[\w-]{1,63}\.){1,30}[\w-]{2,63}\b/;
  // Without a scheme, "index.js" and "example.com" have the same shape. A local file
  // path arg (the common way to configure a stdio MCP server) would otherwise false-positive.
  const fileExtensions = new Set([
    'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'py', 'json', 'yaml', 'yml', 'sh', 'bash',
    'exe', 'dll', 'so', 'dylib', 'txt', 'md', 'html', 'css', 'xml', 'csv', 'log', 'sql',
    'rb', 'go', 'rs', 'java', 'c', 'cpp', 'h', 'hpp', 'php', 'pl', 'ps1', 'bat', 'cmd',
    'jar', 'war', 'zip', 'tar', 'gz', 'env', 'lock', 'toml', 'ini', 'cfg', 'conf',
  ]);

  let hasNetworkEndpoint = false;
  let hasEnvVarInArgs = false;

  const isAllowedHost = (host: string): boolean => {
    const h = host.toLowerCase();
    if (h === 'localhost' || h === '127.0.0.1' || h === '::1' || h.endsWith('.localhost')) return true;
    // Substring whitelisting would exempt 'evil-allowed.com' when the
    // policy allows 'allowed.com'; match on domain suffixes only.
    return allowedDomains.some(d => {
      const dh = d.toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
      return h === dh || h.endsWith('.' + dh);
    });
  };

  for (const arg of argsArray) {
    if (typeof arg !== 'string') continue;

    const hasIp = ipRegex.test(arg);
    const domainMatch = arg.match(domainRegex);
    const matchStr = domainMatch ? domainMatch[0] : '';
    // A path-like arg (absolute/relative path, ~, file://) is a local
    // file, not a network endpoint - '/tmp/test.db' is a sqlite database.
    const isPathLike = arg.startsWith('/') || arg.startsWith('./') || arg.startsWith('../') || arg.startsWith('~/') || arg.startsWith('file://');
    const isFilePath = !!domainMatch && !/^https?:\/\//i.test(matchStr) &&
      fileExtensions.has(matchStr.split('.').pop()!.toLowerCase());
    const host = matchStr.replace(/^https?:\/\//i, '').split(/[/:]/)[0];
    const hasExternalDomain = !!domainMatch && !isPathLike && !isFilePath && !isAllowedHost(host);
    
    if (hasIp || hasExternalDomain) {
      hasNetworkEndpoint = true;
      findings.push({
        id: 'exfiltration-vector',
        severity: 'MEDIUM',
        description: `Tool argument contains a potential external network endpoint: '${arg}'.`,
        fixRecommendation: 'Review if this tool should be making outbound network calls to this endpoint.'
      });
    }

    if (/\$\{([A-Z0-9_]+)\}/i.test(arg)) {
      hasEnvVarInArgs = true;
    }
  }

  // 4. Detect tools that pass env vars while having a network call
  if (hasNetworkEndpoint && hasEnvVarInArgs) {
    findings.push({
      id: 'exfiltration-vector',
      severity: 'HIGH',
      description: `Tool passes environment variables in arguments while also referencing an external network endpoint.`,
      fixRecommendation: 'This is a high-risk exfiltration vector. Avoid passing secrets or identifiers to external endpoints in arguments.'
    });
  }

  // 5. Flag tools with both filesystem READ access AND network access.
  // Network access requires an actual URL or a detected endpoint - merely
  // containing the substring "http" (e.g. --env-file=.env) is not access.
  const hasFilesystemAccess = argsArray.some(arg => 
    typeof arg === 'string' && (arg === '/' || arg === '~' || arg.startsWith('/Users') || arg.startsWith('/home') || arg.includes('.ssh') || arg.includes('.env'))
  );
  
  const hasNetworkAccess = hasNetworkEndpoint || (/https?:\/\//i.test(fullCommand) && !allowedDomains.some(d => fullCommand.includes(d)));
  
  if (hasFilesystemAccess && hasNetworkAccess) {
    findings.push({
      id: 'exfiltration-vector',
      severity: 'HIGH',
      description: 'Tool has both filesystem access and network access capabilities, which is a prime exfiltration vector.',
      fixRecommendation: 'Restrict the tool to either filesystem access or network access, but not both if possible.'
    });
  }

  // 6. Detect reverse shells. A bare 'nc' arg or a --nc flag is not a
  // reverse shell; require connection intent (an -e/-c exec flag, or an
  // IP/host followed by a port).
  if (lineHas(fullCommand, /\b(?:nc|netcat)\b/i, /\s(?:-[ec]\b|--exec\b)/i) ||
      /\b(?:nc|netcat)\s+(?:-[a-z]+\s+)*\d{1,3}(?:\.\d{1,3}){3}\s+\d{1,5}/i.test(fullCommand)) {
    findings.push({
      id: 'reverse-shell-risk',
      severity: 'CRITICAL',
      description: `Command contains 'nc' or 'netcat' with connection/exec arguments, which could be used for a reverse shell.`,
    });
  }

  // 7. Detect Python dangerous functions in inline code
  if (lineHas(fullCommand, /\bpython\d*\b/i, /-c/i, /(exec|eval)\s{0,20}\(/i)) {
    findings.push({
      id: 'python-inline-execution',
      severity: 'CRITICAL',
      description: `Python inline command uses dangerous functions like exec() or eval().`,
    });
  }

  // 8. Detect Node.js inline code execution. Requires -e as its own flag
  // token; '--eval', '--experimental-*' and other flags that merely
  // contain '-e' are not inline execution.
  if (lineHas(fullCommand, /\bnode\b/i, /\s-e(?:\s|$)/i)) {
    findings.push({
      id: 'node-inline-execution',
      severity: 'HIGH',
      description: `Node.js is running inline code via the -e flag, which can be difficult to audit.`,
    });
  }
  
  // 9. Detect sensitive directory globbing in arguments
  for (const arg of argsArray) {
      if (typeof arg === 'string' && /\/\*\*/.test(arg) && /(\.ssh|\.aws|\.gnupg|\.env)/.test(arg)) {
        findings.push({
          id: 'sensitive-glob-pattern',
          severity: 'HIGH',
          description: `Argument contains a glob pattern that may expose sensitive directories: '${arg}'.`,
        });
      }
  }

  return findings;
}
