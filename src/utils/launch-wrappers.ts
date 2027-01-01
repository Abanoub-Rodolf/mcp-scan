// Configs often start a server through a shell, cmd or env. These peel those
// layers so every scanner grades the command that really runs.
import { launcher } from './npm-args.js';

export interface Command { command: string; args: string[] }

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ash', 'ksh', 'fish']);
const PREFIXES = new Set(['exec', 'command', 'nohup', 'time', 'then', 'do', 'else']);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;
const MAX_DEPTH = 4;
const MAX_COMMANDS = 16;

/**
 * Splits a shell command line into simple commands, honoring quotes, so an
 * operator or a launcher name inside a quoted string is not read as a launch.
 * cmd.exe has no backslash escapes: there a backslash is a path separator.
 */
export function splitCommandLine(line: string, escapes = true): string[][] {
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
    } else if (c === '"' || (escapes && c === "'")) {
      quote = c;
      word ??= '';
    } else if (escapes && c === '\\') {
      if (line[i + 1] === '\n') i++;
      else word = (word ?? '') + (line[++i] ?? '');
    } else if (c === '>' || c === '<') {
      // 2>&1, >file: drop the descriptor and the target, neither is an argument.
      if (word !== null && /^\d$/.test(word)) word = null;
      endWord();
      while (line[i + 1] === '>' || line[i + 1] === '&') i++;
      redirected = true;
    } else if (';&|\n()'.includes(c)) endCommand();
    else if (/\s/.test(c)) endWord();
    else word = (word ?? '') + c;
  }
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

function fromWords(words: string[], depth: number, out: Command[]): void {
  let i = 0;
  while (i < words.length && (ASSIGNMENT.test(words[i]) || PREFIXES.has(words[i]))) i++;
  if (i < words.length) unwrap(words[i], words.slice(i + 1), depth, out);
}

function unwrap(command: string, args: string[], depth: number, out: Command[]): void {
  if (out.length >= MAX_COMMANDS) return;
  const name = launcher(command);
  if (depth < MAX_DEPTH) {
    if (name === 'env') return fromWords(envCommand(args), depth + 1, out);
    if (SHELLS.has(name)) {
      const flag = args.findIndex(a => /^-[a-z]*c$/i.test(a));
      if (flag >= 0 && args[flag + 1] !== undefined) {
        for (const words of splitCommandLine(args[flag + 1])) fromWords(words, depth + 1, out);
        return;
      }
    }
    if (name === 'cmd') {
      const flag = args.findIndex(a => /^\/[ck]$/i.test(a));
      if (flag >= 0) {
        const rest = args.slice(flag + 1);
        const commands = rest.length === 1 ? splitCommandLine(rest[0], false)
          : splitCommandLine(rest.map(a => (/[\s"]/.test(a) ? `"${a.replace(/"/g, '')}"` : a)).join(' '), false);
        for (const words of commands) fromWords(words, depth + 1, out);
        return;
      }
    }
  }
  out.push({ command, args });
}

/** The commands a config entry really starts, with wrappers removed. */
export function unwrapCommands(command: unknown, args: unknown): Command[] {
  const list = (Array.isArray(args) ? args : args && typeof args === 'object' ? Object.values(args) : [])
    .filter((a): a is string => typeof a === 'string');
  const out: Command[] = [];
  if (typeof command === 'string' && command) unwrap(command, list, 0, out);
  return out;
}
