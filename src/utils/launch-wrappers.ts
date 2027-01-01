// Configs often start a server through a shell, cmd, env or a tool we have
// never heard of. These peel those layers so every scanner grades the command
// that really runs, and record what could not be read.
import { launcher } from './npm-args.js';
import { dockerCommand } from './launch-runners.js';
import { plainAssignment } from './secret-values.js';

export interface Command { command: string; args: string[] }
export type Shell = 'posix' | 'cmd' | 'pwsh' | 'field';

export interface Unwrapped {
  commands: Command[];
  /** Why part of the line could not be read. Empty when all of it was. */
  unreadable: string[];
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ash', 'ksh', 'fish', 'csh', 'tcsh']);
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

/** Programs whose arguments hold a whole command line. */
export const takesLine = (command: string) => SHELLS.has(launcher(command)) || /^(cmd|env|powershell|pwsh|su|sudo|ssh|eval)$/.test(launcher(command));

/**
 * The words of a launch as its shell sees them: lines split, assignments as
 * NAME=v. Secrets are found and masked from this one reading.
 */
export function launchWords(command: string | undefined, args: string[]): string[] {
  // A whole command line may also stand in "command" itself. Each command of it
  // is read like any launch, and the last one takes the args.
  const lines = command && /\s/.test(command) ? splitCommandLine(command, 'field') : [];
  if (lines.length > 0 && lines[0][0] !== command) {
    lines[lines.length - 1] = lines[lines.length - 1].concat(args);
    return lines.flatMap(words => {
      const assigned = plainAssignment(words);
      return assigned !== words || /\s/.test(words[0]) ? assigned : [words[0], ...launchWords(words[0], words.slice(1))];
    });
  }
  if (![command ?? '', ...args].some(takesLine)) return args;
  const quoting = launcher(command) === 'cmd' ? 'cmd' : 'posix';
  const out: string[] = [];
  // One by one: a call cannot take the half million words a hostile line holds.
  const add = (found: string[]) => { for (const word of found) out.push(word); };
  let loose: string[] = [];
  // Arguments of one word each form a command together: cmd /c setx NAME v.
  const close = () => {
    const at = loose.findIndex(w => /^(set|setenv|setx|\$env:\w+(=.*)?)$/is.test(w));
    add(at < 0 ? loose : [...loose.slice(0, at), ...plainAssignment(loose.slice(at))]);
    loose = [];
  };
  for (const arg of args) {
    if (!/\s/.test(arg) && !/^\$env:.*[;&|]/i.test(arg)) { loose.push(arg); continue; }
    close();
    add(splitCommandLine(arg, quoting).flatMap(plainAssignment));
  }
  close();
  return out;
}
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

// Options of env that change nothing about what runs, and those with a value.
const ENV_PLAIN = /^(-|-[i0v]+|--(ignore-environment|null|debug|list-signal-handling|(block|default|ignore)-signal(=.*)?))$/;
const ENV_VALUE = /^(-[i0v]*[uC]|--unset|--chdir)$/;
const ENV_JOINED = /^(-[i0v]*[uC].|--(unset|chdir)=)/;

function envCommand(given: string[], unreadable: Set<string>): string[] {
  let args = given;
  let splits = 0;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    // -S holds env's own options and the command in one string, joined or not.
    const split = /^(?:-[i0v]*S|--split-string(?:=|$))([\s\S]*)$/.exec(a);
    if (split) {
      if (++splits > MAX_DEPTH) {
        unreadable.add(TOO_DEEP);
        return [];
      }
      const line = split[1] || (args[++i] ?? '');
      args = [...splitCommandLine(line, 'posix', unreadable).flat(), ...args.slice(i + 1)];
      i = -1;
    } else if (a === '--') return args.slice(i + 1);
    else if (ENV_VALUE.test(a)) i++;
    else if (!a.startsWith('-')) {
      if (!ASSIGNMENT.test(a)) return args.slice(i);
    } else if (!ENV_PLAIN.test(a) && !ENV_JOINED.test(a)) unreadable.add('env is given an option mcp-scan does not know');
  }
  return [];
}

const LINE_FLAG = /^(-[a-zA-Z]*c|--(command|cmd|exec|run|call))$/;

const namesRunner = (args: string[]) => args.some(a => a.split(/[\s=;&|"'`()]+/).some(w => w !== '' && RUNNERS.has(launcher(w.replace(/^-[a-zA-Z](?=[a-z])/, '')))));

// The commands a shell is told to run: with a "c" among its flags the line is
// the first word that is not an option, wherever the flag stands. Without one
// the shell runs a script file. Shells differ in their options, so a runner
// named in any other word is reported instead of guessed at.
function shellCommands(args: string[], unreadable: Set<string>): string[][] | undefined {
  let told = false;
  let line: string | undefined;
  let i = 0;
  for (; i < args.length && /^[-+]./.test(args[i]); i++) {
    const a = args[i];
    if (a === '--') { i++; break; }
    if (a.startsWith('--command=')) { line = a.slice(10); break; }
    if (/^-[a-zA-Z]*c[a-zA-Z]*$/.test(a) || a === '--command') told = true;
    else if (/\s/.test(a)) unreadable.add('a shell option holds a whole line');
    if (/^[-+][a-zA-Z]*[oO]$/.test(a) || a === '--rcfile' || a === '--init-file') i++;
  }
  if (told) line ??= args[i];
  if (told && line === undefined) unreadable.add('a shell is told to run a line that is not there');
  const commands = line === undefined ? undefined : splitCommandLine(line, 'posix', unreadable);
  // sh -c 'exec "$@"' name npx ...: the words after the name are the command.
  const all = commands?.some(words => words.some(w => w === '$@' || w === '$*'));
  const unfollowed = [...args.slice(0, i), ...(all ? [] : args.slice(i + 1))];
  if (/^[-+]/.test(args[0] ?? '') && namesRunner(line === undefined ? args : unfollowed)) unreadable.add('a package runner stands in a shell option mcp-scan does not know');
  return all ? commands!.map(words => words.flatMap(w => (w === '$@' || w === '$*' ? args.slice(i + 2) : [w]))) : commands;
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
    const rest = at < 0 ? [] : args.slice(at + 1).filter(a => a !== '--');
    // One word with spaces is a whole line for their shell mode.
    if (/\s/.test(rest[0] ?? '')) lines.push(rest.join(' '));
    else if (at >= 0) return [rest];
  } else if (!LAUNCHERS.has(name) && !INERT.has(name)) {
    // sudo, timeout, wsl, volta run: whatever it is, a launcher named later runs.
    // "su -s /bin/sh" only names the shell for a line that comes later.
    const at = args.findIndex((a, i) => LAUNCHERS.has(launcher(a)) && !(SHELLS.has(launcher(a)) && /^(-s|--shell)$/.test(args[i - 1] ?? '')));
    // A whole line starts with a launcher, or stands behind a flag that takes
    // one (su -c, --command=), or chains commands. PowerShell starts a line with "&".
    const spaced = (at < 0 ? args : args.slice(0, at)).flatMap((a, i, all) => {
      const line = a.replace(/^(--?[\w-]+=|-[a-zA-Z](?=[a-z]))?\s*(&\s*)?/, '');
      const told = LINE_FLAG.test(all[i - 1] ?? '') || /^(-c|--(command|cmd|exec|run|call)=)/.test(a);
      const first = line.trim().split(/\s+/, 8).find(w => !ASSIGNMENT.test(w) && !PREFIXES.has(w)) ?? '';
      return /\s/.test(line) && (told || /&&|\|\|/.test(line) || LAUNCHERS.has(launcher(first))) ? [line] : [];
    });
    for (const line of spaced) lines.push(line);
    if (at >= 0) return [args.slice(at), ...lines.flatMap(l => splitCommandLine(l, 'posix', out.unreadable))];
  }
  return lines.flatMap(l => splitCommandLine(l, 'posix', out.unreadable));
}

// PowerShell takes any shortened form of a flag, after "-" or "/".
const pwshFlag = (a: string, flag: string) => /^[-/]./.test(a) && flag.startsWith(a.slice(1).toLowerCase());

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
  if (name === 'env') return fromWords(envCommand(args, out.unreadable), depth + 1, out);
  if (SHELLS.has(name) || name === 'eval') {
    // eval joins its words and reads them again.
    // "eval $(fnm env)" sets up the shell from a tool's own output.
    const joined = args.join(' ');
    const commands = name !== 'eval' ? shellCommands(args, out.unreadable)
      : /^\s*(\$\(|`|\$$)/.test(joined) ? undefined : splitCommandLine(joined, 'posix', out.unreadable);
    if (commands) {
      for (const words of commands) fromWords(words, depth + 1, out);
      return;
    }
  }
  if (name === 'cmd') {
    // The line may follow "/c" without a space; Git Bash doubles the slash.
    const flag = args.findIndex(a => /^\/{1,2}[ck]/i.test(a));
    const joined = flag < 0 ? '' : args[flag].replace(/^\/+[ck]/i, '');
    if (flag >= 0) return fromLine([...(joined ? [joined] : []), ...args.slice(flag + 1)], 'cmd', depth, out);
    if (args.length > 0) out.unreadable.add('cmd is given options mcp-scan does not know');
  }
  if (name === 'powershell' || name === 'pwsh') {
    if (args.some(a => a === '-ec' || pwshFlag(a, 'encodedcommand'))) out.unreadable.add('the command is base64 encoded');
    const flag = args.findIndex(a => pwshFlag(a, 'command'));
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
      for (const a of list) lines[lines.length - 1]?.push(a);
      if (lines[0] && LAUNCHERS.has(launcher(lines[0][0]))) problems.forEach(p => out.unreadable.add(p));
      for (const words of lines) fromWords(words, 1, out);
    }
  }
  return { commands: out.commands, unreadable: [...out.unreadable] };
}

/** The commands a config entry really starts, with wrappers removed. */
export const unwrapCommands = (command: unknown, args: unknown): Command[] => unwrapLaunch(command, args).commands;
