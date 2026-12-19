# KillStealers DESIGN notes

This document traces the build specification (`killstealers_cli_spec.md`)
to the implementation and records every deliberate deviation.

## Spec -> implementation trace

| Spec section | Implementation |
|---|---|
| 0/2 Goal + safety | `internal/pipeline` orchestrates; no code path executes the sample; `internal/proc` enforces argv-only subprocesses, captured output, timeouts, process-tree kill (Unix: process group kill; Windows: `taskkill /T /F /PID`) |
| 1 Language & stack | Go 1.24, zero third-party dependencies (stdlib + optional CGo libyara), single static binaries, cross-compiles |
| 3 Input handling | `main.go` (positional + interactive `Enter Exe :`), `prepareInput` in pipeline.go: symlink resolution, extension policy + exact warning text, PE fail-fast |
| 4 Stage 1 | `internal/pe`: full parser (headers, sections, imports, exports, TLS, debug, security, CLI header, overlay, Rich header), pefile-compatible imphash, Shannon entropy, language priority .NET > Go > Delphi > MSVC |
| 4 Stage 2 | `stage2DIE`: `diec -j` first, plain-text fallback, verbatim display, 30 s default timeout, `[DIE: ...]` notes |
| 4 Stage 3 | `stages3and4`: per-file YARA scan of `rules/generic/`, `<Name> detected!` lines, explicit no-match line, per-file compile errors reported but non-fatal |
| 4 Stage 4 | data-driven `config/unpackers.json`; `{input}`/`{output_dir}` placeholders; live-streamed tool output; output becomes the working sample; layered re-scan with depth cap (default 3) and content-hash cycle detection; unmapped matches continue on the current sample |
| 4 Stage 5 | per-suite scanning; weighted scoring (`meta.weight` > confidence map > 1); `meta.priority` tie-break; exact tie -> report/ask, never auto-pick; no match -> exact spec message |
| 4 Stage 6 | `extractors/<family>.exe` from the per-suite map (sanitized), existence check with the spec message, live output, `KSEXTRACT:JSONFILE:` artifact surfacing |
| 5 Report | `internal/report` + `--json-out`; full structured run record |
| 6 CLI flags | all spec flags implemented, plus documented additions (`--yes`, `--min-score`, `--max-unpack-depth`, `--yara-engine`, `--yara-bin`, `--die-bin`, `--config-dir`, `--family`) |
| 7 Error handling | fail-fast PE errors; missing-dir warnings (once); DIE absent -> continue; non-zero exits surfaced with stderr; timeout + tree kill; symlink re-validation |
| 8 Testing | table-driven tests per stage; mockable external tools; synthetic corpus; UPX packed-vs-unpacked comparison (score 7 packed -> 4 unpacked, same winner); imphash-overlap families (salat UPX and redline CFX2 fixtures share the 4-import UPX import set); 3-way tie fixture for the tie-break logic |

## Engine design: why "hybrid"

The spec offered `hillu/go-yara` (requires CGo everywhere) or a
"pure-Go YARA-compatible matcher". Re-implementing the YARA language is
a compatibility dead-end (your suites use `pe`/`math` modules, private
rules, regex, `matches`, count-based conditions). Instead:

- Default build = pure Go and **uses the real yara binary** via
  subprocess (`--print-meta --print-namespace`), exactly like diec.
  100% rule compatibility, cross-compiles to Windows trivially.
- `-tags libyara` build = in-process libyara via hand-rolled CGo
  bindings (no third-party module): `yr_compiler_add_fd` per rules file,
  `yr_rules_scan_file` with a 4-arg callback (YARA 4.5 ships
  `YR_SCAN_CONTEXT*` as the first parameter), typed meta extraction.
- Both backends scan **one rules file per invocation**. This mirrors the
  CLI engine's isolation, attributes matches to suite files for
  scoring, and prevents a duplicate rule name across two of your files
  (ACRSTEALER_C2_IOCs exists in both ACRStealer_c2.yar and
  ACRStealer_suite.yar) from breaking compilation of the whole set.

Note for ACRSTEALER_C2_IOCs: because the standalone file is kept as-is
(per your per-suite mapping choice), an IOC hit counts once per file -
ACR family score += 2 for a single C2 string. Document that; dropping
the duplicate file removes the double count.

## Scoring model (exact)

- Per matched rule: `meta.weight` (integer) if present; else
  `meta.confidence` prefix map (high=3, medium=2, low=1); else 1.
- Family = per-suite map in `config/families.json` (e.g. both Salat
  suites group to "SalatStealer"; the whole redmeta suite groups to
  "RedMeta"); fallback `meta.family` sanitized, then file base name.
- Family score = sum of rule weights; family priority = max rule
  `meta.priority`.
- Sort: score desc, priority desc, name asc. Top score < `--min-score`
  -> unclassified. Equal score and priority at the top -> tie: ask
  (interactive), honor `--family`, otherwise exit 3 without dispatch.
- Commercial protectors (VMProtect/Themida) are flagged by stage 3 for
  visibility only; `config/unpackers.json` intentionally has no mapping
  and no dispatch path exists for them, per the stated scope.

## Deviations from the spec (and why)

1. **JSON instead of TOML** for the mapping configs. The spec allows
   either ("config/unpackers.toml or .json"). Zero third-party modules
   keeps offline builds and trivial cross-compilation; JSON is stdlib.
   Key names match the spec example (`tool`, `args`,
   `timeout_seconds`).
2. **Stage 1 prints an `Imphash` line by default.** The spec's console
   block shows only Hash/Language/Entropy/Flags, but its prose says
   "display SHA256 + imphash by default". Both honored: default shows
   sha256 + imphash; `--verbose` adds MD5/SHA1 and per-section entropy.
3. **Exit codes exist** (0/1/2/3/4, see README). The spec does not define
   them; distinct values make CI usable. Tie -> 3, unclassified -> 2.
4. **`--family` tie-break flag.** The spec says ties must not be
   auto-picked; this flag is an explicit operator pick restricted to
   the tied set - never speculative.
5. **Config-driven dispatch name**: the spec hardcodes
   `extractors/{family}.exe`; KillStealers uses the per-suite mapped
   extractor name (e.g. `RedMetaSuite`, `SalatStealer_Extractor`, as
   named in your own rule notes) with the same existence-check message
   shape.
6. **The shipped unpackers/extractors are stubs** that satisfy the
   contracts (marker lines, output files) so the pipeline is testable
   end-to-end before your real binaries land. Every stub self-identifies
   on every line of output.
7. **Stage 4 output detection**: marker line first
   (`KSUNPACK:OUTPUT:<path>`), newest-PE-in-output-dir fallback. The
   spec does not define how outputs are detected; the contract is
   documented in EXTRACTOR_SPEC.md.

## YARA compatibility notes (verified empirically, YARA 4.5.2)

- All six family rule files compile clean with `--fail-on-warnings`.
- One rule was functionally defective and was fixed in place with a
  documented QA note (META_HOMOGLYPH_MARKER_DIR: wide-encoding of
  `\xd0\xbe` produces `D0 00 BE 00`, not the UTF-16LE bytes for
  U+043E; and the ascii variant encoded "Windоxs"). See
  docs/RULES_QA.md.
- `pe.number_of_imports` counts imported functions; fixtures verified.
- yara CLI 4.5.2 exits 0 even on no-match; the subprocess engine treats
  stdout lines as the source of truth so version-specific exit codes
  cannot corrupt results.
