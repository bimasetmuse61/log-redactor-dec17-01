import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

// Fastest log secret redactor.
//
// The brief's three passes, in order, are
//   keys:   /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   emails: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   cards:  /\b(?:\d{4}[- ]?){3}\d{4}\b/g               -> [CARD]
// Applied naively, the email regex is the whole cost: at every position in a
// run of local-part characters it greedily consumes the run, fails to find
// '@', and backtracks, which is quadratic in run length (long hex ids and
// hashes in logs make this dominate). This program computes the same three
// passes exactly, but cheaper:
//
// * The file is handled as a latin1 string (one byte = one char). Every
//   character the patterns name is ASCII, and \b/\d without the u flag only
//   treat [A-Za-z0-9_] as word characters, so bytes >= 0x80 behave exactly
//   like the non-ASCII characters they are part of. Writing the result back
//   as latin1 reproduces every untouched byte. It also keeps the string
//   one-byte, which the regex engine and charCodeAt both prefer.
// * Keys use the brief's regex (non-capturing, prefixes reordered), but via
//   exec so the text between keys is never materialised as a joined string.
// * Emails are found from the '@' outwards: indexOf('@') jumps straight to
//   the only positions that can match. The local part of a match ending at
//   that '@' is exactly the maximal run of local characters before it
//   (bounded by the previous match), and the domain part is the greedy
//   [A-Za-z0-9.-]+ \. [A-Za-z]{2,} : scanning the maximal domain run and
//   taking the last dot that is preceded by at least one domain character
//   and followed by at least two letters, then the maximal letter run,
//   gives the same extent the regex's backtracking finds.
// * Cards use the brief's regex, applied to each text segment between
//   [KEY]/[EMAIL] replacements. No card match can include '[' or ']' or a
//   letter, so every card lies inside one segment, and the characters
//   flanking a segment in the replaced text (']' before, '[' after, or the
//   ends of the text) are non-word exactly like the ends of the segment
//   itself, so \b behaves identically. The same argument lets the email
//   pass run per key-segment: an email match cannot include '[' or ']',
//   its local run is stopped by ']' and its domain run by '[', which is
//   what the segment bounds enforce.

const LOCAL = new Uint8Array(256); // email local-part characters
const DOMC = new Uint8Array(256);  // email domain characters
const LET = new Uint8Array(256);   // ASCII letters
for (let c = 0; c < 256; c++) {
  const al = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const dg = c >= 48 && c <= 57;
  LOCAL[c] = al || dg || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  DOMC[c] = al || dg || c === 46 || c === 45 ? 1 : 0;
  LET[c] = al ? 1 : 0;
}

const KEYS = /(?:mfk|[sp]k)_[A-Za-z0-9_-]{12,}/g;
const CARDS = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// Emails then cards over s[a..b), a segment between key replacements.
function segment(s, a, b) {
  let last = a, pos = a, out = '';
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0 || at >= b) break;
    let i = at - 1;
    while (i >= last && LOCAL[s.charCodeAt(i)]) i--;
    const start = i + 1;
    if (start < at) {
      let j = at + 1, dot = -1;
      while (j < b) {
        const c = s.charCodeAt(j);
        if (!DOMC[c]) break;
        // j + 2 < b: both letters after the dot must lie inside the
        // segment; the key prefix after b is letters too, but in the
        // replaced text a '[' stands there and stops the domain run.
        if (c === 46 && j > at + 1 && j + 2 < b &&
            LET[s.charCodeAt(j + 1)] && LET[s.charCodeAt(j + 2)]) dot = j;
        j++;
      }
      if (dot > 0) {
        let e = dot + 1;
        while (e < b && LET[s.charCodeAt(e)]) e++;
        const t = s.slice(last, start);
        out += (t.length < 16 ? t : t.replace(CARDS, '[CARD]')) + '[EMAIL]';
        last = e; pos = e;
        continue;
      }
    }
    pos = at + 1;
  }
  const t = s.slice(last, b);
  return out + (t.length < 16 ? t : t.replace(CARDS, '[CARD]'));
}

function redact(s) {
  KEYS.lastIndex = 0;
  let last = 0, out = '', m;
  while ((m = KEYS.exec(s))) {
    out += segment(s, last, m.index) + '[KEY]';
    last = KEYS.lastIndex;
  }
  return out + segment(s, last, s.length);
}

// IO
const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
writeFileSync(outDir + '/' + name.slice(0, -3) + '.out',
              redact(readFileSync(inDir + '/' + name, 'latin1')), 'latin1');
