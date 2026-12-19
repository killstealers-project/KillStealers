# KillStealers external-tool contracts

KillStealers shells out to three classes of operator-controlled tool.
This document is the contract each class must honor so future real
binaries can drop into `tools/` and `extractors/` without pipeline
changes. The shipped binaries are stubs implementing exactly these
contracts.

## 1. Detect-It-Easy (`diec`)

- Looked up as `--die-bin` value, `diec` in the tools dir (relative to
  the killstealers executable or the working directory), then PATH
  (v0.2.0: on Windows any regular file in the tools dir counts; on
  Unix a discovered binary needs the exec bit). Run
  `killstealers doctor` to verify what resolves on your machine.
- Invoked as `diec -j <sample>` first; if the installed version rejects
  `-j`, retried as `diec <sample>`.
- Raw output is displayed verbatim; a JSON or text payload is fine.
- 30 s default timeout (global `--timeout` overrides). Absence or
  failure never aborts the run.

## 2. Unpackers (tools/)

Mapped per generic rule name in `config/unpackers.json`:

```json
"ConfuserEx2": {
  "tool": "tools/CE2-Unpacker.exe",
  "args": ["{input}", "--out", "{output_dir}"],
  "timeout_seconds": 120
}
```

Rules:

- `{input}` is replaced with the current working sample path;
  `{output_dir}` with a pipeline-created, empty directory.
- The tool receives an argv (never a shell string) - never re-invoke a
  shell on the input path.
- stdout/stderr are streamed live to the console and captured.
- The unpacker must NOT execute the sample either; static unpackers only.
- **Output detection**: the tool may print any number of
  `KSUNPACK:OUTPUT:<path>` lines (recommended); the pipeline takes the
  first existing path. Without a marker, the pipeline uses the most
  recently modified MZ file directly in `{output_dir}`.
- If the tool produces no recognizable output, the pipeline keeps the
  current sample and stops the unpack loop (never spins).
- Exit codes: 0 = success (output may or may not exist); non-zero is
  reported with the captured stderr; timeouts kill the process tree.
- On success the output becomes the working sample for stages 3/5/6,
  is re-scanned for layered packing, and its content hash feeds cycle
  detection (same output twice = loop, stop).

## 3. Family extractors (extractors/)

Naming: `extractors/<Extractor>.exe` where `<Extractor>` comes from
`config/families.json` (per-suite map) or, absent a mapping, from the
sanitized family label (`[A-Za-z0-9_-]` only).

Invocation:

```
extractors/<Family>.exe <working-sample-path>
```

(the current working sample - post-unpack output when stage 4 ran)

Contract:

- argv[1] = sample path. More flags may be added later; current stubs
  accept only argv[1].
- stdout/stderr are streamed live and captured.
- Progress/instrumentation lines are free-form.
- To emit a structured result, write a file (JSON recommended, default
  name `<Family>_extractor_output.json` in the current directory) and
  print the marker line:

  ```
  KSEXTRACT:JSONFILE:<path>
  ```

  Every marker path that exists is surfaced in the console summary and
  the JSON report (`extractor.files`).
- Exit codes: 0 success; non-zero reported with stderr tail.
- Timeout: 120 s default (configurable via `--timeout`).

## JSON report schema (--json-out)

Written by the pipeline after every completed run (including
unclassified/tie runs):

```jsonc
{
  "tool_version": "0.1.0",
  "started_utc": "...", "finished_utc": "...",
  "input_path": "...",        // original sample
  "working_path": "...",      // post-unpack sample if stage 4 ran
  "hashes": { "md5", "sha1", "sha256", "imphash" },
  "language": { "name", "detail", "confidence" },
  "entropy": { "file": 6.25, "sections": [ { "name", "entropy" } ] },
  "flags": [ "x64", "PACKED?", "UNSIGNED", "ASLR", "DEP", "STRIPPED-DEBUG", "ANOM-SECTIONS" ],
  "cert": { "signed": true, "thumbprint": "...", "serial": "...", "blocklist_hit": "" },
  "die": { "available": false, "raw": "", "note": "..." },
  "generic": { "matches": [ { "rule": "UPX", "file": "packers_native_classic.yar", "meta": { } } ], "errors": [ ] },
  "unpacking": [ { "step": 1, "rule": "UPX", "tool": "...", "args": [ ], "exit_code": 0,
                   "timed_out": false, "duration_ms": 12, "output_path": "...", "output_sha256": "..." } ],
  "families": { "scores": [ { "family": "SalatStealer", "score": 4, "priority": 0,
                              "rules": [ ], "suites": [ ] } ],
                "winner": "SalatStealer", "ties": [ ], "min_score": 1 },
  "extractor": { "family": "SalatStealer", "path": "...", "exit_code": 0,
                 "timed_out": false, "stdout": "...", "files": [ ] },
  "classification": "SalatStealer"
}
```

`classification` values: a family name, `unclassified`, or
`tie(FamilyA|FamilyB|...)`.

## Stub disclosure (resolved in v0.4.2)

Through v0.4.1 four shipped extractors were still *stubs* compiled from
`toolsrc/extractorstub` (canned suite data, no sample parsing):
`ACRStealer`, `AuraStealer`, `RedMetaSuite`, `SalatStealer_Extractor`.
The v0.4.2 double-check round replaced all four with real static
extractors built from the byte-verified anchor sets of their own rule
suites (`toolsrc/acrextractor`, `toolsrc/auraextractor`,
`toolsrc/redmetaextractor`, `toolsrc/salatextractor`); identification now
parses the sample and the JSON reports only what is actually present in
it. `toolsrc/extractorstub` remains only as the historical dev scaffold
and builds nothing that ships. The `tools/UPX-Unpacker` and
`tools/CE2-Unpacker` contracts are unchanged.
