// What a value is: a stand-in, a password inside a connection string, or a
// real secret judged together with the name it is filed under.

const PLACEHOLDER_TOKENS = [
  'changeme', 'change_me', 'change-me', 'changeit', 'changethis',
  'your-api-key', 'your_api_key', 'yourapikey',
  'placeholder', 'dummy', 'redacted', 'test123', 'example', 'foobar',
  'insertkeyhere', 'replacewithkey', 'insert_', 'insert-', 'replaceme', 'replace_me', 'replace-me', 'replace_with', 'replace-with', 'change_this', 'change-this',
  'your_', 'your-', 'yourtoken', 'yourkey', 'yourpassword', '_here', '-here', '...', '…',
  'my-secret', 'my_secret', 'my-api', 'my_api', 'my-token', 'my_token',
];

// ${VAR}, ${input:x}, $VAR, $env:VAR, %VAR%, {{ x }} and secret-manager references.
const REFERENCE = /\$\{[^{}]{0,200}\}|\$\([^()]{0,200}\)|^\$(?:[Ee][Nn][Vv]:)?[A-Za-z_]\w*$|^%\w+%$|\{\{[^{}]{0,200}\}\}|^(op|vault|env|secret|keychain):|^arn:/;
// A password that is only one of these words was written to be replaced.
const STAND_IN_PASSWORDS = new Set([
  'password', 'passwd', 'pass', 'pwd', 'secret', 'mypassword', 'my_password', 'db_password', 'dbpassword', 'userpassword', 'token',
]);

export function isPlaceholderValue(text: string): boolean {
  const lower = text.toLowerCase();
  if (PLACEHOLDER_TOKENS.some(token => lower.includes(token))) return true;
  return /x{4,}/i.test(text) || /<[a-z0-9_ .:-]{1,60}>/i.test(text);
}

export const isReference = (text: string) => REFERENCE.test(text);

export function isPlaceholderPassword(password: string): boolean {
  return isReference(password) || isPlaceholderValue(password) || STAND_IN_PASSWORDS.has(password.toLowerCase())
    || /^(\*+|x{3,}|\{.*\}|\[.*\])$/i.test(password);
}

// "Passw0rd!", "MyPassword1!", "your_password_1": a stand-in dressed to satisfy
// a password rule. Only for a value under a secret's name: in a connection
// string the host says whether it is real.
const DRESSED = /^((my|your|db|user|admin|app|test)[_-]?)?(password|passwd|pass|pwd|secret|token|changeme)$/;
function isDressedStandIn(value: string): boolean {
  if (value.length > 64) return false;
  let end = value.length;
  while (end > 0 && !/[a-z]/i.test(value[end - 1])) end--;
  return DRESSED.test(value.slice(0, end).toLowerCase().replace(/@/g, 'a').replace(/0/g, 'o').replace(/\$/g, 's'));
}

// Words that configure how a password is handled, and the defaults of local databases.
const NOT_A_PASSWORD = new Set(['disabled', 'enabled', 'required', 'optional', 'keychain', 'external', 'anonymous', 'readonly',
  'interactive', 'automatic', 'passthrough', 'undefined', 'postgres', 'rootroot', 'adminadmin', 'mariadb']);

/** A plain word of 8 or more letters under a password's name is a password. */
export function isPlainPassword(key: string, value: string): boolean {
  return /(password|passwd|(^|[_-])(pwd|pass))$/i.test(key) && value.length >= 8
    && /^[A-Za-z]+([-_.][A-Za-z]+)*$/.test(value) && !/password|passwd|secret/i.test(value)
    && !NOT_A_PASSWORD.has(value.toLowerCase()) && !isPlaceholderPassword(value);
}

/** Password of an ADO, libpq or JDBC style "key=value" connection string. */
export function keyValuePassword(value: string): string | null {
  const field = (names: string) => new RegExp(`(?:^|[;\\s?&])(?:${names})\\s*=\\s*("[^"]*"|'[^']*'|[^;\\s&]+)`, 'i').exec(value);
  if (!field('host|server|data source|user id|user|uid|dbname|database')) return null;
  return field('password|pwd')?.[1].replace(/^["']|["']$/g, '') ?? null;
}

/** Password of an HTTP Basic credential, when the base64 really holds one. */
export function basicAuthPassword(value: string): string | null {
  const encoded = /\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/])/.exec(value)?.[1];
  if (!encoded) return null;
  const pair = Buffer.from(encoded, 'base64').toString('utf8');
  return /^[\x20-\x7e]*:[\x20-\x7e]{3,}$/.test(pair) ? pair.slice(pair.indexOf(':') + 1) : null;
}

export const PEM_HEADER = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/;

/** The PEM text of a value, also when the whole file was base64 encoded. */
export function pemText(value: string): string | null {
  if (PEM_HEADER.test(value)) return value;
  const encoded = /LS0tLS1CRUdJTi[A-Za-z0-9+/]{30,}={0,2}/.exec(value)?.[0];
  const decoded = encoded ? Buffer.from(encoded, 'base64').toString('utf8') : '';
  return PEM_HEADER.test(decoded) ? decoded : null;
}

// A header with "..." where the key body belongs is a documentation sample.
export const isEmptyPem = (pem: string) => /KEY(?: BLOCK)?-----(\s|\\n)*(\.\.\.|…|x{3,}|<|your)/i.test(pem);

const SECRET_NAME = /secret|token(?!s|iz)|password|passwd|credential|api_?key|access_?key|private_?key|(^|_)(pass|pat|auth|authorization)($|_)|_pwd($|_)/i;
// TOKEN_URL, SECRET_NAME and KEY_ID name where a secret lives, not the secret.
const ABOUT_A_SECRET = /_(url|uri|path|file|dir|name|id|header|endpoint|type|ttl|limit|arn|env|var|prefix|algorithm|expiry|timeout|enabled|mode|method|provider|scopes?|region|host|user|username|store|location|server|issuer|audience|domain|realm|manager|service|policy|port|profile|format|duration|seconds|days|count|size|length|strategy|source|callback)$/i;
// --no-auth and ENABLE_TOKEN are switches: what follows them is not a secret.
const SWITCH = /^(no|disable|enable|skip|use|allow|require|requires|with|without|is)_/i;

export function isSecretName(key: string): boolean {
  const name = key.replace(/^-+/, '').replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/-/g, '_');
  return SECRET_NAME.test(name) && !ABOUT_A_SECRET.test(name) && !SWITCH.test(name);
}

export function entropyBits(str: string): number {
  const counts = new Map<string, number>();
  for (const char of str) counts.set(char, (counts.get(char) ?? 0) + 1);
  return [...counts.values()].reduce((sum, n) => sum - (n / str.length) * Math.log2(n / str.length), 0);
}

/**
 * For a value already filed under a secret's name: is it an actual secret? A
 * 32 digit hex key tops out at 4 bits a character, and a password is short, so
 * the bare entropy threshold misses both.
 */
export function looksSecret(raw: string): boolean {
  const value = raw.replace(/^(Bearer|Token|ApiKey|Basic)\s+/i, '');
  if (value.length < 8 || /\s/.test(value) || isPlaceholderPassword(value) || isDressedStandIn(value)) return false;
  // Counting digits are typed by hand as a stand-in.
  if (/^[A-Za-z_-]{0,8}1234567\d*$/.test(value)) return false;
  // Package specs and host names.
  if (/^@[^/]+\/|@\d+\.\d/.test(value) || /^([a-z0-9-]+\.)+[a-z]{2,}(:\d+)?$|^[\w.-]+:\d{2,5}$/.test(value)) return false;
  // Paths, links, file names, booleans, numbers, env names and plain words.
  if (/^([/~.]|[A-Za-z]:\\)/.test(value) || value.includes('://') || /\.(json|pem|key|txt|env|ya?ml|crt)$/i.test(value)) return false;
  if (/^(true|false|\d+(\.\d+)?)$/i.test(value) || /^[A-Z0-9]*(_[A-Z0-9]+)+$/.test(value) || /^[A-Za-z]+([-_.][A-Za-z]+)*$/.test(value)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(c => c.test(value)).length;
  return classes >= 3 || (value.length >= 16 && /\d/.test(value) && entropyBits(value) >= 3);
}

/** A key or token passed in the query part of a URL. */
export function querySecret(value: string): string | null {
  const query = /^[a-z][a-z0-9+.-]*:\/\/[^\s?#]*\?([^\s#]+)/i.exec(value)?.[1];
  for (const [key, v] of new URLSearchParams(query ?? '')) if (isSecretName(key) && looksSecret(v)) return key;
  return null;
}

/**
 * One simple command of a shell that assigns without NAME=v, brought into that
 * form: PowerShell's "$env:NAME = v", fish's "set -gx NAME v", csh's "setenv
 * NAME v", "setx NAME v". The value keeps its spaces.
 */
export function plainAssignment(words: string[]): string[] {
  const env = /^\$env:([A-Za-z_]\w*)(?:=([\s\S]*))?$/i.exec(words[0] ?? '');
  if (env) {
    const rest = words.slice(1);
    if (env[2] === undefined && !rest[0]?.startsWith('=')) return words;
    return [`${env[1]}=${[env[2] ?? '', ...rest].join(' ').trim().replace(/^=\s*/, '')}`];
  }
  if (!/^(set|setenv|setx)$/i.test(words[0] ?? '')) return words;
  // setx: /M stands alone, /S /U /P take a value, before the name or behind the value.
  const option = (word = '') => words[0].toLowerCase() === 'setx' && /^\/[msup]$/i.test(word);
  let name = 1;
  while (words[name]?.startsWith('-') || option(words[name])) name += option(words[name]) && !/m$/i.test(words[name]) ? 2 : 1;
  // fish erases, lists and asks with the same word: no value follows there.
  if (words.slice(1, name).some(flag => /^-[a-zA-Z]*[eqnSh]|^--(erase|query|names|show|help)$/.test(flag))) return words;
  let end = name + 1;
  while (end < words.length && !option(words[end])) end++;
  return /^[A-Za-z_]\w*$/.test(words[name] ?? '') && end > name + 1 ? [`${words[name]}=${words.slice(name + 1, end).join(' ')}`] : words;
}

/** The value an argument assigns to a name: --flag=v, NAME=v or "Header: v". */
export function namedValue(arg: string): { key: string; value: string } | null {
  const m = /^(-{0,2}[A-Za-z][\w.-]*)=(.+)$/s.exec(arg) ?? /^([A-Za-z][\w-]*):\s+(.+)$/s.exec(arg);
  return m ? { key: m[1], value: m[2] } : null;
}
