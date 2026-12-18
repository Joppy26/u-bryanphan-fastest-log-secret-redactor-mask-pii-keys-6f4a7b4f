// Fastest Log Secret Redactor: Mask PII & Keys
//
// Semantics are exactly, in order:
//   s.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]')
//    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]')
//    .replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]')
// but faster:
//  * The input is handled as a latin1 (byte) string. Every character the
//    patterns name is ASCII, and every byte >= 0x80 of a UTF-8 sequence is
//    a non-word, non-matching character just like the decoded character,
//    so byte-wise and text-wise results agree and bytes round-trip exact.
//  * Keys and cards use equivalent, cheaper regex shapes.
//  * Emails use a manual scan anchored on '@' (see redactEmails): the
//    naive regex backtracks quadratically over long alphanumeric runs
//    that contain no '@', which dominates its runtime on log text.
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

// Character-class tables indexed by byte value.
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const ALPHA = new Uint8Array(256); // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1; // 0-9
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = ALPHA[c] = 1; // A-Z
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = ALPHA[c] = 1; // a-z
LOCAL[46] = LOCAL[95] = LOCAL[37] = LOCAL[43] = LOCAL[45] = 1; // . _ % + -
DOMAIN[46] = DOMAIN[45] = 1; // . -

// Equivalent to s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,
// '[EMAIL]'). Why it matches the regex:
//  * A match contains exactly one '@' (neither side's class includes it),
//    so matches are found by scanning '@' positions left to right and
//    resuming after each match's end, exactly like the regex engine.
//  * For a fixed '@', the leftmost start the regex can take is the start
//    of the maximal local-class run ending just before it (clamped to
//    the resume point); if that run is empty there is no match at this
//    '@', and whether the domain matches does not depend on the start.
//  * The domain part is greedy with backtracking: [A-Za-z0-9.-]+ takes
//    the maximal domain run, then gives back characters until a '.'
//    followed by at least two letters can end the match. That is the
//    rightmost '.' in the run (with at least one domain character
//    before it) whose next two characters are letters; the match then
//    ends after the maximal letter run following that '.'.
function redactEmails(s) {
  const n = s.length;
  let out = '';
  let cursor = 0; // start of the not-yet-copied region / resume point
  let search = 0; // next index to look for '@' from
  let any = false;
  for (;;) {
    const p = s.indexOf('@', search);
    if (p < 0) break;
    search = p + 1;
    if (p < cursor) continue;
    let start = p;
    while (start > cursor && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === p) continue; // empty local part
    let q = p + 1;
    while (q < n && DOMAIN[s.charCodeAt(q)]) q++;
    let dot = -1;
    for (let i = q - 3; i >= p + 2; i--) {
      if (s.charCodeAt(i) === 46 && ALPHA[s.charCodeAt(i + 1)] && ALPHA[s.charCodeAt(i + 2)]) {
        dot = i;
        break;
      }
    }
    if (dot < 0) continue;
    let end = dot + 3;
    while (end < n && ALPHA[s.charCodeAt(end)]) end++;
    // Assign (not +=) on the first match so the rope starts at a real
    // slice instead of '' + slice.
    if (any) out += s.slice(cursor, start) + '[EMAIL]';
    else out = s.slice(cursor, start) + '[EMAIL]';
    any = true;
    cursor = end;
    if (search < end) search = end;
  }
  return any ? out + s.slice(cursor) : s;
}

// [sp]k|mfk matches exactly sk, pk and mfk; the card shape puts the same
// three optional separators in the same three gaps as (?:\d{4}[- ]?){3}\d{4}.
// Both shapes measured faster in V8 than the brief's literal spelling.
const KEY_RE = /(?:[sp]k|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARD_RE = /\b\d{4}(?:[- ]?\d{4}){3}\b/g;

function redact(s) {
  s = s.replace(KEY_RE, '[KEY]');
  s = redactEmails(s);
  s = s.replace(CARD_RE, '[CARD]');
  return s;
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

let inputs = null;
try {
  const names = readdirSync(inputDir);
  inputs = names.filter((name) => name.endsWith('.in'));
  // The contract is a single <id>.in file; if a lone file arrives under
  // another name, still process it rather than falling through to stdin.
  if (inputs.length === 0 && names.length === 1) inputs = names;
} catch {
  inputs = null;
}

if (inputs && inputs.length > 0) {
  try {
    mkdirSync(outputDir, { recursive: true });
  } catch {}
  for (const name of inputs) {
    const text = readFileSync(inputDir + '/' + name, 'latin1');
    const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
    writeFileSync(outputDir + '/' + outName, redact(text), 'latin1');
  }
} else {
  // No mounted input (e.g. the public sample check): stdin -> stdout.
  const text = readFileSync(0, 'latin1');
  process.stdout.write(redact(text), 'latin1');
}
