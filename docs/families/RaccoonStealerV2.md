# Raccoon Stealer v2 (Record Breaker / Marksman)

## 1. Family overview

Raccoon Stealer v2 is the C-language rewrite of the Raccoon
malware-as-a-service (itself sold since early 2019), first seen
2022-07-03 after the v1 operation's takedown; the community calls it
"Record Breaker" and the panel "Marksman". Compared with v1 it dropped
the Telegram-based C2 bootstrap in favor of hardcoded initial C2
addresses, added dynamic WinAPI resolution, and moved the full feature
configuration server-side: the loader beacons
`machineId=<MachineGuid>|<UserName>&configId=<RC4 key>` over plain HTTP
and the C2 answers with the feature set (downloaded DLLs `nss3.dll` /
`sqlite3.dll` / `GdiPlus.dll` / `Gdi32.dll`, feature flags, extension
and wallet lists). Per Zscaler ThreatLabz (July 2022) the 2022
generation stored all string literals as base64+RC4 (generic key
`edinayarossiya`, C2 lists under a per-build key that doubles as the
beaconed `configId`) behind a mutex like `8724643052` and an
`S-1-5-18` SYSTEM check; per Sekoia (June 2022) the response tokens
prefix every feature (`sgnl_`, `tlgrm_`, `ews_`, `grbr_`, `dscrd_`,
`wlts_`, `scrnsht_`, `sstmnfo_`, later `xtntns_`/`ldr_1`).

## 2. Kit provenance

v0.3.5 corpus (4 samples, delivered as sha256-named AES zips, password
`infected`):

| sha256 (prefix) | form | notes |
|---|---|---|
| `1dc91900…` | MSG_NET .NET crypter (91 KB) | RC4 static-array loader; unpacked here |
| `0992771f…` | native crypter (1.08 MB, 2022-01) | unnamed sections, entropy ~8.0 |
| `575b3fe7…` | native crypter (1.40 MB, 2022-02) | unnamed sections, 950 KB `.data` |
| `8181e548…` | VB6 crypter (778 KB, 2022-03, `mscdxqwsdcs.exe`) | MSVBVM60 + CryptDeriveKey |

The unpacked inner build recovered from the .NET crypter (sha256
`56e5bf81da8dcea83b9b34352d67428e602ee199feaa58162de3e2eef22188c1`,
82 432 bytes, timestamped 2023-11-29, `.text$mn`/`.rdata$voltmd`
sections) is the corpus's representative native form.

## 3. Technical analysis (100% static, byte-verified)

**The MSG_NET .NET crypter layer.** The loader is a small .NET assembly
(types `MSG_NET.Eugene`, `MSG_NET.Angelo`, `MSG_NET.Program`,
`MSG_NET.RemoteObjects`) that carries the stealer as CLR static arrays:
`<PrivateImplementationDetails>` fields of
`__StaticArrayInitTypeSize=16/1196/82432` mapped through the FieldRVA
table. In the corpus build the layout is contiguous —
`[1196-byte array][82432-byte RC4-encrypted payload][16-byte key]` —
and textbook RC4 with the 16-byte key (`2e34fb4027929889f7dbfab29ec53aa7`)
decrypts the payload straight to an MZ PE. This round's extractor
performs that unpack statically (FieldRVA adjacency + RC4 + MZ gate) and
dumps the inner PE as an artifact.

**The unpacked native build.** The inner PE carries the complete marker
set in plaintext: all nine feature flags (`sgnl_` `tlgrm_` `ews_`
`grbr_` `dscrd_` `wlts_` `scrnsht_` `sstmnfo_` `xtntns_`), the beacon
strings `machineId=` / `&configId=`, the transport
`Content-Type: application/x-object`, `S-1-5-18`, `MachineGuid`,
`token:`, the browser stores (`Login Data`, `Web Data`, `Local State`,
`cookies.sqlite`, `formhistory.sqlite`, `Network\Cookies`), the NSS and
sqlite3 resolution chains, the GDI+ screenshot chain, the Chromium
`"encrypted_key":"`/`logins.json` JSON field fragments and the
multipart `Content-Disposition: form-data; name="file"; filename="`
exfil header. Per-build material recovered:

- **configId** `8401e21bbb0060afb24ce21fda90f5cb` — a standalone
  32-hex C-string; the RC4 key beaconed to the C2 (the 2022-generation
  C2-list key of the Zscaler write-up).
- **a 443-entry named-object table** of per-build random names:
  mutexes `MTX*`, semaphores `SMPHR_*`, waitable timers `WTMR_*`,
  events `ev_*`, registry values `reg*` and helper names
  (`s_*`/`t*`/`8-char` tokens) — the build's synchronization namespace.

**String storage note.** In this Nov-2023 generation the capability
strings are plaintext; the classic base64+RC4 storage of the 2022
generation was attempted with both documented keys (`edinayarossiya`
and the recovered configId) against every base64 candidate in the
inner PE — no hit, i.e. the initial C2 endpoint is not stored as a
base64+RC4 C-string in this build (and the full feature config is
C2-delivered at run time by design). Documented as a boundary rather
than worked around.

**The remaining delivery forms.** `0992771f…`/`575b3fe7…` are native
crypters (unnamed sections with uniform ~8.0 entropy, 6-import stubs);
`8181e548…` is a VB6 crypter with keyboard-mashed version info
(`Lemsfsemcsemc` / `mscdxqwsdcs.exe`) — the same wrapper lineage as the
Oksi corpus's `0239bcbf…`. None carries a Raccoon-specific static
anchor.

## 4. YARA suite (rules/raccoonstealerv2_suite.yar)

- `RaccoonStealerV2_Suite` (weight 3, high): the unpacked-native marker
  quorum (4 of the 9 feature flags; or `machineId=`+`&configId=` with a
  flag; or `application/x-object` with two flags) or the MSG_NET
  crypter shape (`MSG_NET` + `__StaticArrayInitTypeSize` +
  `RemoteObjects`).
- `RaccoonStealerV2_Suite_Support` (weight 1, low): the 2022-generation
  RC4/deobfuscation opcodes (adapted from SEKOIA.IO's public
  `infostealer_win_raccoon_v2_rc4`, DRL 1.1, attributed in the header),
  the per-build named-object table shape (`MTX*`/`SMPHR_*`/`WTMR_*`
  census) and generic credential-theft context — under 200 KB, matching
  the unpacked size class.

Validation: the suite fires on the .NET crypter form and on the
unpacked inner payload (both rules); 0 fires on the repo's own
3046-file corpus and all cross-family negatives. The packed native
crypters and the VB6 crypter fire nothing — by design (see §8).

## 5. Extractor (toolsrc/raccoonv2extractor)

Contract per EXTRACTOR_SPEC.md §3
(`RaccoonStealerV2_extractor_output.json`, `KSEXTRACT:JSONFILE:`
marker, exit 0 on completion). Pipeline:

1. **Cryptographic unpack** (.NET form): the FieldRVA table is walked
   (grabberkit; the v0.3.5 round fixed three latent ECMA-335 table-size
   bugs — ClassLayout, ImplMap and the Event/Property block — that
   misaligned the walk on assemblies with P/Invoke rows), every
   `[blob][16-byte key]` adjacency of the mapped arrays is tried as an
   RC4 combination and gated on the MZ signature; the recovered inner
   PE is dumped as `RaccoonV2_inner_payload.bin` and analyzed.
2. **Marker census** on the working image (inner when unpacked): strong
   (family-specific) vs weak (generic) markers with a quorum — two
   strong markers, or one strong backed by four weak.
3. **Config extraction**: the per-build configId key (32-hex C-string
   census) and the per-build named-object table; the classic
   base64+RC4 storage is attempted with the documented keys
   (`edinayarossiya`, the recovered configId).
4. The packed wrapper forms are detected (VB6 crypter shape, unnamed
   high-entropy sections) and deliberately not claimed; the boundaries
   are reported.

## 6. IOCs

- configId `8401e21bbb0060afb24ce21fda90f5cb` — the per-build RC4 key
  beaconed to the C2 (corpus build).
- Inner payload sha256
  `56e5bf81da8dcea83b9b34352d67428e602ee199feaa58162de3e2eef22188c1`
  (Nov-2023 native build, RC4 key
  `2e34fb4027929889f7dbfab29ec53aa7` in the MSG_NET loader).
- Loader assembly shape: `MSG_NET.*` types +
  `__StaticArrayInitTypeSize` static arrays.
- Wrapper lineage: `mscdxqwsdcs.exe` / `Lemsfsemcsemc` (VB6 crypter).
- Research IOCs (2022 generation, not in corpus): string key
  `edinayarossiya`, C2 key `59c9737264c0b3209d9193b8ded6c127` /
  `hxxp://51.195.166.184/`, mutex `8724643052` (Zscaler).

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** the MSG_NET unpack path previously
bypassed the marker quorum (`!quorum && inner == nil`), so any
MSG_NET-unpackable .NET sample with zero Raccoon markers identified —
four Destiny-Stealer builds in the corpus did. The quorum (2 strong or
1 strong + 4 weak markers on the working image) is now ALWAYS required;
the recovered inner payload is only the census target, never an
identification by itself.

`work/validations/raccoon-stealer-v2.json` — positives: the MSG_NET
.NET crypter (unpacked to the inner PE, artifact + sha256 + configId +
443 named objects + 13 strong markers). Negatives: the two native
crypters and the VB6 crypter (exit 0, `identified:false`, documented
boundaries — packed wrappers without a Raccoon-specific anchor), the
Oksi native core, the Mystic build, the repo fixtures and the
cross-family matrix — all exit 0, `identified:false`. YARA: suite fires
as documented in §4; corpus FP scan clean.

## 8. Limitations & known gaps

- The initial C2 endpoint of the Nov-2023 generation is not stored as
  base64+RC4 C-strings (both documented keys fail against every base64
  candidate in the unpacked build); the full feature configuration is
  C2-delivered at run time by design. Neither is recoverable from the
  binary's bytes; documented.
- The two native crypters and the VB6 crypter are packed delivery
  wrappers; their payload layers are not statically unpacked this round
  (the VB6 layer needs the operator's CryptDeriveKey passphrase).
- The 2022-generation opcode signatures in the support rule are adapted
  from SEKOIA.IO's public rule and fire on that generation's unpacked
  samples; the Nov-2023 corpus build compiles differently (handled by
  the marker-quorum rule).
