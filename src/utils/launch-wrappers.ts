// Configs often start a server through a shell, cmd, env or a tool we have
// never heard of. These peel those layers so every scanner grades the command
// that really runs, and record what could not be read.
import { launcher } from './npm-args.js';
import { dockerCommand } from './launch-runners.js';

export interface Command { command: string; args: string[] }
export type Shell = 'posix' | 'cmd' | 'pwsh' | 'field';

export interface Unwrapped {
  commands: Command[];
  /** Why part of the line could not be read. Empty when all of it was. */
  unreadable: string[];
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ash', 'ksh', 'fish']);
const RUNNERS = new Set(['npx', 'npm', 'bunx', 'bun', 'pnpm', 'pnpx', 'yarn', 'uvx', 'uv', 'pipx', 'deno', 'docker', 'podman']);
const LAUNCHERS = new Set([...RUNNERS, ...SHELLS, 'env', 'cmd']);
const PREFIXES = new Set(['exec', 'command', 'nohup', 'time', 'then', 'do', 'else']);
// They only print or look up the names they are given.
const INERT = new Set(['echo', 'printf', 'which', 'type', 'grep', 'cat', 'man', 'ls', 'test', '[', 'export', 'set', 'cd', 'mkdir', 'rm', 'pkill', 'killall']);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
// A word that is nothing but a variable: $X, ${X:-y}, $env:X, %X%, !X!. A bare
// "$" is what is left of "$(...)". A path that starts with one is not matched.
const VARIABLE = /^(\$([A-Za-z_]\w*|env:[A-Za-z_]\w*|\{[^{}]*\})?|%[A-Za-z_][\w()]*%|![A-Za-z_]\w*!)$|^`/;
// Far past any real config. A line beyond them is reported, never dropped in silence.
const MAX_DEPTH = 64;
const MAX_COMMANDS = 256;
const TOO_DEEP = 'it nests or chains more commands than mcp-scan follows';

export const isRunner = (command: string) => RUNNERS.has(launcher(command));

/**
 * Splits a shell command line into simple commands, honoring quotes, so an
 * operator or a launcher name inside a quoted string is not read as a launch.
 * Only a POSIX shell has backslash escapes: elsewhere a backslash is a path
 * separator, and cmd.exe does not quote with "'". "field" is a whole line
 * written into "command", where "'" inside a word is an apostrophe in a path.
 */
export function splitCommandLine(line: string, shell: Shell = 'posix', problems?: Set<string>): string[][] {
  const escapes = shell === 'posix';
  const commands: string[][] = [];
  let words: string[] = [];
  let word: string | null = null;
  let quote = '';
  let redirected = false;
  const endWord = () => {
    if (word !== null && !redirected) words.push(word);
    if (word !== null) redirected = false;
    word = null;
  };
  const endCommand = () => {
    endWord();
    redirected = false;
    if (words.length > 0) commands.push(words);
    words = [];
  };
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = '';
      else if (escapes && quote === '"' && c === '\\' && '"\\$`'.includes(line[i + 1] ?? '')) word += line[++i];
      else word += c;
    } else if (c === '"' || (c === "'" && shell !== 'cmd' && (shell !== 'field' || word === null || word.endsWith('=')))) {
      quote = c;
      word ??= '';
    } else if (escapes && c === '\\') {
      if (line[i + 1] === '\n') i++;
      else word = (word ?? '') + (line[++i] ?? '');
    } else if (c === '>' || c === '<') {
      // 2>&1, >file: drop the descriptor and the target, neither is an argument.
      if (word !== null && word.length === 1 && c !== word && /\d/.test(word)) word = null;
      endWord();
      while (line[i + 1] === '>' || line[i + 1] === '&') i++;
      redirected = true;
    } else if (';&|\n()'.includes(c)) endCommand();
    else if (/\s/.test(c)) endWord();
    else word = (word ?? '') + c;
  }
  if (quote) problems?.add('a quote is never closed');
  endCommand();
  return commands;
}

function envCommand(args: string[]): string[] {
  let i = 0;
  for (; i < args.length; i++) {
    const a = args[i];
    if (a === '-S' || a === '--split-string') return [...(splitCommandLine(args[i + 1] ?? '')[0] ?? []), ...args.slice(i + 2)];
    if (a === '-u' || a === '--unset' || a === '-C' || a === '--chdir') i++;
    else if (a === '--') return args.slice(i + 1);
    else if (!a.startsWith('-') && !ASSIGNMENT.test(a)) break;
  }
  return args.slice(i);
}

interface Walk { commands: Command[]; unreadable: Set<string> }

function fromWords(words: string[], depth: number, out: Walk): void {
  let i = 0;
  while (i < words.length && (ASSIGNMENT.test(words[i]) || PREFIXES.has(words[i]))) i++;
  if (i >= words.length) return;
  // PowerShell sets a variable with "$x = y": nothing is launched.
  if (words[i].startsWith('$') && (words[i].includes('=') || words[i + 1]?.startsWith('='))) return;
  unwrap(words[i], words.slice(i + 1), depth, out);
}

// Command lines a runner or an unknown tool passes on to something else.
function inner(name: string, args: string[], out: Walk): string[][] {
  const lines: string[] = [];
  if (name === 'npx' || name === 'npm') {
    for (let i = 0; i < args.length; i++) {
      const joined = /^(?:--call|-c)=([\s\S]*)$/.exec(args[i]);
      if (joined) lines.push(joined[1]);
      else if ((args[i] === '-c' || args[i] === '--call') && args[i + 1] !== undefined) lines.push(args[++i]);
    }
  } else if (name === 'docker' || name === 'podman') {
    // The container's command is read like any other launch: shells, env,
    // full paths, variables and tools we have never heard of.
    const inside = dockerCommand(args);
    if (inside?.entrypoint) return [[inside.entrypoint, ...inside.rest]];
    // A lone variable there is most often an argument of the image's program.
    if (inside?.rest[0] && !inside.rest[0].startsWith('-') && !VARIABLE.test(inside.rest[0])) return [inside.rest];
    // "exec", and flags for the image's own entrypoint. A word after a flag
    // is that flag's value, such as a container called "npx".
    const at = args.findIndex((a, i) => i > 1 && LAUNCHERS.has(launcher(a)) && !/^(docker|podman)$/.test(launcher(a)) && !args[i - 1].startsWith('-'));
    if (at >= 0) return [args.slice(at)];
  } else if (name === 'pnpm' || name === 'yarn') {
    const at = args.indexOf('exec');
    if (at >= 0) return [args.slice(at + 1).filter(a => a !== '--')];
  } else if (!LAUNCHERS.has(name) && !INERT.has(name)) {
    // sudo, timeout, wsl, volta run: whatever it is, a launcher named later runs.
    const at = args.findIndex(a => LAUNCHERS.has(launcher(a)));
    // PowerShell starts a command line with "&".
    const spaced = (at < 0 ? args : args.slice(0, at)).map(a => a.replace(/^\s*&\s*/, ''))
      .filter(a => /\s/.test(a) && LAUNCHERS.has(launcher(a.trim().split(/\s/, 1)[0])));
    lines.push(...spaced);
    if (at >= 0) return [args.slice(at), ...lines.flatMap(l => splitCommandLine(l, 'posix', out.unreadable))];
  }
  return lines.flatMap(l => splitCommandLine(l, 'posix', out.unreadable));
}

// cmd and PowerShell join the words after their flag back into one line.
function fromLine(rest: string[], shell: Shell, depth: number, out: Walk): void {
  const line = rest.length === 1 ? rest[0] : rest.map(a => (/[\s"]/.test(a) ? `"${a.replace(/"/g, '')}"` : a)).join(' ');
  for (const words of splitCommandLine(line, shell, out.unreadable)) fromWords(words, depth + 1, out);
}

function unwrap(command: string, args: string[], depth: number, out: Walk): void {
  if (depth > MAX_DEPTH || out.commands.length >= MAX_COMMANDS) {
    out.unreadable.add(TOO_DEEP);
    return;
  }
  // Every launch passes here, so what is not in the config is said here.
  if (VARIABLE.test(command)) out.unreadable.add('the command is held in a variable');
  const name = launcher(command);
  if (name === 'env') return fromWords(envCommand(args), depth + 1, out);
  if (SHELLS.has(name) || name === 'eval') {
    const flag = args.findIndex(a => /^(-[a-z]*c|--command)$/i.test(a));
    const at = args[flag + 1] === '--' ? flag + 2 : flag + 1;
    // eval joins its words and reads them again.
    // "eval $(fnm env)" sets up the shell from a tool's own output.
    const joined = args.join(' ');
    const line = name === 'eval' ? (/^\s*(\$\(|`|\$$)/.test(joined) ? undefined : joined) : flag >= 0 ? args[at] : undefined;
    if (line !== undefined) {
      for (const words of splitCommandLine(line, 'posix', out.unreadable)) fromWords(words, depth + 1, out);
      return;
    }
  }
  if (name === 'cmd') {
    const flag = args.findIndex(a => /^\/[ck]$/i.test(a));
    if (flag >= 0) return fromLine(args.slice(flag + 1), 'cmd', depth, out);
  }
  if (name === 'powershell' || name === 'pwsh') {
    if (args.some(a => /^-(e|ec|enc|encodedcommand)$/i.test(a))) out.unreadable.add('the command is base64 encoded');
    const flag = args.findIndex(a => /^-(c|com|command)$/i.test(a));
    if (flag >= 0) return fromLine(args.slice(flag + 1), 'pwsh', depth, out);
  }
  out.commands.push({ command, args });
  for (const words of inner(name, args, out)) fromWords(words, depth + 1, out);
}

/** The commands a config entry really starts, and what could not be read. */
export function unwrapLaunch(command: unknown, args: unknown): Unwrapped {
  const list = (Array.isArray(args) ? args : args && typeof args === 'object' ? Object.values(args) : [])
    .filter((a): a is string => typeof a === 'string');
  const out: Walk = { commands: [], unreadable: new Set() };
  if (typeof command === 'string' && command) {
    unwrap(command, list, 0, out);
    // A whole command line written into "command". A path with spaces also
    // splits, and then names no launcher.
    if (/\s/.test(command) && !LAUNCHERS.has(launcher(command))) {
      const problems = new Set<string>();
      const lines = splitCommandLine(command, 'field', problems);
      // The args of the entry follow the last command of the line.
      lines[lines.length - 1]?.push(...list);
      if (lines[0] && LAUNCHERS.has(launcher(lines[0][0]))) problems.forEach(p => out.unreadable.add(p));
      for (const words of lines) fromWords(words, 1, out);
    }
  }
  return { commands: out.commands, unreadable: [...out.unreadable] };
}

/** The commands a config entry really starts, with wrappers removed. */
export const unwrapCommands = (command: unknown, args: unknown): Command[] => unwrapLaunch(command, args).commands;
