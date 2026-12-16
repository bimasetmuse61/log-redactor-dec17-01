# log-redactor-dec17-01

Entry for make.fun "Fastest Log Secret Redactor: Mask PII & Keys"
(`u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f`).

`main.ts` imports `main.mjs` (Node 22, standard library only). The program
reads the only file in `/input` (or `$MAKEFUN_INPUT_DIR`), replaces API keys,
then email addresses, then 16-digit card sequences — exactly the brief's
three regex passes, in order — and writes `/output/<id>.out` byte-for-byte
otherwise unchanged.

The naive email regex is quadratic in the length of local-part character
runs (greedy consume, fail to find `@`, backtrack), which dominates on logs
full of hex ids. This entry instead finds emails from the `@` outwards with
`indexOf`, scans the domain run once to find the same extent the regex's
backtracking would, and runs the key/card regexes per text segment between
replacements so no joined intermediate string is materialised. The file is
handled as latin1 (one byte = one char; every pattern character is ASCII),
so untouched bytes round-trip exactly. See the comments in `main.mjs` for
the equivalence arguments.

Verified against the kit examples byte-for-byte and fuzzed against the
brief's three `replace` calls on ~90k adversarial cases (0 mismatches).
On the 1.8 MB practice log the transform runs ~12x faster than the
reference three-replace program locally.
