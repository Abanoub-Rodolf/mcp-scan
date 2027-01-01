// Pinning is judged from the version text alone: no registry lookup, so the
// same config always grades the same.
import semver from 'semver';
import type { LaunchedPackage } from './launch-spec.js';

export type PinState = 'pinned' | 'missing' | 'tag' | 'floating';

// SHA-1 or SHA-256. A short hash or a git tag can be moved or collided.
const FULL_COMMIT = /^([0-9a-f]{40}|[0-9a-f]{64})$/i;
const DIGEST = /^sha(256|384|512):[0-9a-f]{32,}$/i;
// PEP 440 release, with the optional pre, post, dev and local parts in every
// spelling it normalizes ("1.0-rc1", "1.0.alpha_2", "1.0-1").
const PEP440_EXACT = /^v?(\d+!)?\d+(\.\d+)*([-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?\d*)?(-\d+|[-_.]?(post|rev|r)[-_.]?\d*)?([-_.]?dev[-_.]?\d*)?(\+[a-z0-9]+([-_.][a-z0-9]+)*)?$/i;
const RANGE_CHARS = /[\^~<>|*,!]|\s|(^|\.)x($|\.)/i;
// An image tag names one build when it carries a full version, a date or a commit.
// Every other tag, such as current-alpine3.19 or 20-slim, is moved to newer builds.
const ONE_BUILD_TAG = /^([a-z]+[-_])?v?\d+\.\d+\.\d+|\d{4}-\d{2}-\d{2}|(^|[-_.])(\d{8}|sha-?[0-9a-f]{7,40})([-_.]|$)|^(?=\d*[a-f])(?=[a-f]*\d)[0-9a-f]{7,40}$/i;

export function pinState(p: LaunchedPackage): PinState {
  const v = p.version;
  if (p.ecosystem === 'git') return v && FULL_COMMIT.test(v) ? 'pinned' : 'floating';
  if (v === null || v === '') return 'missing';
  // A variable is filled in elsewhere: unknown here, so not graded as a range.
  if (v.includes('${')) return 'tag';
  if (p.ecosystem === 'oci') return DIGEST.test(v) || ONE_BUILD_TAG.test(v) ? 'pinned' : 'floating';
  if (v === 'latest') return 'floating';
  if (p.ecosystem === 'pypi') {
    const exact = /^(===?)\s*(.+)$/.exec(v);
    const text = exact ? exact[2].trim() : v;
    // A bare "pkg@1.2.3" is uvx's exact form; "==1.*" is a wildcard.
    return PEP440_EXACT.test(text) ? 'pinned' : 'floating';
  }
  const text = v.trim().replace(/^=\s*/, '');
  if (semver.valid(text)) return 'pinned';
  // A partial version such as 1 or 1.2 is an x range to npm.
  return RANGE_CHARS.test(text) || /^v?\d+(\.\d+)?$/.test(text) ? 'floating' : 'tag';
}
