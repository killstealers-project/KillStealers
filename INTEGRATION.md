# RustyStealer integration record (completed in v0.3.7)

The RustyStealer update package landed on main in f3fd930: extractor
(source + both platform binaries), YARA suite, family doc, validation
record, and CHANGELOG/README replacements. That push was built from a
stale v0.3.1-era checkout, so it reverted README.md/CHANGELOG.md to
pre-v0.3.2 content, skipped the families.json registration, and
labelled itself v0.3.2 (colliding with the existing Lumma/RisePro
round). The v0.3.7 repair round completed the integration and restored
the documentation; this file is now the completed record.

## Delivered components

| Artifact | Status |
|---|---|
| `rules/rustystealer_suite.yar` | shipped (f3fd930) |
| `toolsrc/rustystealerextractor/{main.go,anchors.go,go.mod}` | shipped (f3fd930) |
| `extractors/RustyStealer` + `.exe` (linux/windows amd64, go1.24.5, `-trimpath -ldflags "-s -w"`) | shipped (f3fd930) |
| `docs/families/RustyStealer.md` | shipped (f3fd930) |
| `work/validations/rusty-stealer.json` | shipped (f3fd930) |
| `config/families.json` registration (`rustystealer_suite.yar` -> RustyStealer, 122 suites) | merged in v0.3.7 |
| `config/families.json.rustystealer-snippet` | removed in v0.3.7 (merged) |
| `README.md` / `CHANGELOG.md` | restored + refreshed in v0.3.7 |
| pipeline version + prebuilt binaries | 0.3.7 (rebuilt) |

Note: dispatch also worked before the JSON merge via `meta.family`
(set in both rules) and the suite file-name fallback, so the family
was never unreachable - the registration is belt-and-braces per the
repo's per-suite-map convention.

## Build reproduction

```
cd toolsrc/rustystealerextractor
go build -trimpath -ldflags "-s -w" -o ../../extractors/RustyStealer .
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o ../../extractors/RustyStealer.exe .
```

Standalone module (stdlib only) - it intentionally does not import
grabberkit so it builds without the rest of the tree; the contract glue
(KSEXTRACT:JSONFILE: + JSON envelope) is implemented in-module per
EXTRACTOR_SPEC.md.

## Validation summary (full record in work/validations/rusty-stealer.json)

- Extractor: 10/10 kit components identified with their expected role;
  5/5 negative controls (mysticstealer x2, oksistealer, raccoonstealerv2
  x2) exit 0 with `identified:false`.
- YARA: ID rule fires on 8/10 as shipped + the unpacked RDP core (the two
  UPX delivery forms fire only post-unpack; the x86 one has a stripped
  UPX trailer - documented limitation). 0 fires on negatives and on the
  compiled extractor binaries (anchors stored XOR-hex-encoded in the
  extractor source).
- The UPX form `52cc75df` was unpacked with upx 4.2.4 in-session to
  validate the core component; that unpacked image is a validation
  artifact only and is not shipped here (the pipeline reproduces it at
  runtime via stage 4).
- Full 17k-corpus FP matrix not re-run for this single addition (same
  scope note as the Meduza round); suite pre-checked against the
  negative controls and the compiled extractors.

## Sample provenance (for the validation record)

10 sha256-named MalwareBazaar pulls, tag `RustyStealer`, AES zips with
password `infected`, collected 2026-12. Sample SHA-256s are recorded in
`work/validations/rusty-stealer.json`.
