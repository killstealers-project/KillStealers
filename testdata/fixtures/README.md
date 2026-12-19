# Synthetic fixture corpus

Every file in this directory is an **inert synthetic PE** produced by
`toolsrc/fixturegen`: valid PE structure, string data, and marker byte
patterns only. There is no executable code, no real malware, no
borrowed live samples - nothing here runs or infects anything. The
corpus exists so the detection/scoring/dispatch logic can be tested
end-to-end against the exact patterns the YARA suites key on.

- Regenerate: `go run ./toolsrc/fixturegen -out testdata/fixtures`
- `MANIFEST.csv` pins the SHA-256 of every fixture; regeneration is
  deterministic (fixed seeds), so hashes should not drift.
- The fixture table (which fixture exercises which rules) is documented
  in `docs/RULES_SOURCES.md`.

Notable engineered cases:

- `tie_c2_ioc.bin` produces an exact three-way family tie at score 2
  (ACRStealer / AuraStealer / SalatStealer) for the tie-break contract.
- `salat_upx_loader.bin` and `redline_confuserex2.bin` share the
  canonical 4-function kernel32 import table, yielding the shared UPX
  imphash `f1b3a5d24e6ded783e7adfedccfd6dea` that the MalwareBazaar
  research associated with SalatStealer/Lumma/ACR clusters.
- `clean_msvc_hello.bin` and `clean_go.bin` must match no family rule
  and no generic rule - they are the false-positive corpus.
