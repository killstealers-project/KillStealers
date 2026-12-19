# Oksi Stealer

## 1. Family overview

Oksi Stealer is a low-profile Russian-market infostealer named after its
own campaign infrastructure: the native core beacons to a "de4mon" panel
under the path `…/oski/`. No public vendor write-up exists for the family
(as of the v0.3.5 research round); the analysis below is a from-scratch
static reverse of the corpus. The core is an MSVC C++ credential stealer
of the July-2020 generation: Chromium `os_crypt` + `CryptUnprotectData`
and Firefox NSS credential decryption (with the NSS DLLs dropped to
`C:\ProgramData\`), Windows Vault enumeration via `vaultcli.dll`,
credit-card and autofill harvesting from browser SQLite databases, 40+
crypto-wallet directory grabs, Outlook profile theft, screenshots and a
self-delete chain — all exfiltrated as multipart POSTs to the panel with
a `ru-RU` Accept-Language header and a per-build 19-hex-char token.

## 2. Kit provenance

v0.3.5 corpus (5 unique samples, delivered as sha256-named AES zips,
password `infected`):

| sha256 (prefix) | form | notes |
|---|---|---|
| `1214ecff…` | native MSVC x86 C++ core (2020-07-17) | 312 base64+RC4 config strings; fully reversed |
| `0239bcbf…` | VB6 crypter wrapper (2021-10) | MSVBVM60 + CryptDeriveKey; encrypted `.text` |
| `03c7d0b8…` | Getrix-virtualizer .NET form (2022-01) | `Getrix` VM runtime + ATM-themed forms |
| `6e41fff4…` | obfuscated .NET application (2021-12) | "YoutubeDesktop"/RangeManag, Noesis.Javascript + Google OAuth/YouTube gdata |
| `80199402…` | IExpress SFX delivery wrapper (2013 stub) | corrupted-CAB packager |

The IExpress packager signature (mutated cFolders/cFiles CAB header) is
identical to the Mystic campaign's SFX sample — shared campaign tooling.

## 3. Technical analysis (100% static, byte-verified)

**The config chain.** Every configuration string — 312 in the corpus
build — is stored as standard-alphabet base64 of an RC4 ciphertext. A
single decryptor (corpus VA `0x422f70`) runs `b64decode → textbook RC4 →
HeapAlloc` and its result pointers are parked in a global table by a
repeated `push <str> ; call decrypt ; add esp,4 ; mov [slot],eax` motif
(100+ occurrences). The RC4 key is an embedded plaintext C-string
(corpus: `056139954853430408`, 18 digits), initialized alongside the
panel base URL as two adjacent globals (`mov [0x432354], <key VA>` /
`mov [0x4326d8], <gate VA>` — the key and the gate are compiled next to
each other in `.rdata`).

**Recovered corpus configuration** (311/312 strings decrypt; the key was
found by brute force over embedded C-strings, gated on a printable
quorum, then confirmed semantically):

- C2 gate `de4mon-p4nel.site/oski/`, upload endpoint `%s/main.php`
- build token `1BEF0A57BE110FD467A`
- browsers: Chrome, Chromium, Kometa, Amigo, Torch, Orbitum, Comodo
  Dragon, Nichrome, Maxthon5, Sputnik, Epic, Vivaldi, CocCoc, Uran, QIP
  Surf, CentBrowser, Elements, TorBro, CryptoTab, Brave, Firefox, Pale
  Moon, Waterfox, Cyberfox, BlackHawk, icecat, K-Meleon, Thunderbird
  (paths + brand names, all encrypted at rest)
- dropped helper DLLs: `nss3.dll`, `freebl3.dll`, `mozglue.dll`,
  `softokn3.dll`, `sqlite3.dll`, `msvcp140.dll`, `vcruntime140.dll` →
  `C:\ProgramData\` with a `:Zone.Identifier` MOTW mark
- credential chains: `"os_crypt":{"encrypted_key":"` + `\Local State` +
  `CryptUnprotectData`; NSS `PK11SDR_Decrypt`/`PK11_Authenticate`;
  `vaultcli.dll` `VaultOpenVault`/`VaultEnumerateItems`/`VaultGetItem`
- SQL: `SELECT origin_url, username_value, password_value FROM logins`,
  cookies/autofill/credit-cards/formhistory queries for both Chromium
  and moz_* schemas
- wallets: Bitcoin, Ethereum, Electrum (+LTC), ElectronCash, Exodus,
  MultiDoge, Zcash, DashCore, Litecoin and ~30 more; Jaxx IndexedDB
- Outlook: the `9375CFF0413111d3B88A00104B2A6676` profile registry keys
  across Office 13–16
- self-delete: `/c taskkill /pid %d & erase %s & RD /S /Q %s\* & exit`

**Honest quirk.** A handful of the operator's panel-encrypted strings
decrypt with embedded NUL bytes (e.g. `Lo\x00al: %s` for `Local: %s`,
`psapi.\x00ll` for `psapi.dll`): the ciphertext equals the keystream
XOR `\x00`, i.e. the panel's encryptor stored NUL where a character
belongs. The stealer itself truncates those C-strings at run time — a
cosmetic log bug — and the extractor surfaces the byte-faithful
decryption.

**The .NET forms.** `03c7d0b8…` is protected by the **Getrix**
code-virtualizer (namespace `Getrix` with `VirtualMachine`, `Opcodes`,
`Scanner`, `vClass`, `Func`, `Label`, `Var`, `call`, `field`,
`Instance` types plus ATM-themed forms `frmATMLogin`/`frmATMMenu`/
`frmCentralBank`), assembled as `InternalsVisibleToAttribu.exe`.
`6e41fff4…` is a heavily obfuscated .NET application (`RangeManag.exe`,
110 two-letter-renamed types, 19 managed resources) whose original
namespace survives as `YoutubeDesktop` with `Noesis.Javascript` (an
embedded JavaScript engine) and the Google OAuth/YouTube gdata client —
the campaign's decoy/tooling layer.

## 4. YARA suite (rules/oksistealer_suite.yar)

- `OksiStealer_Suite` (weight 3, high): the config-table init motif
  (`68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 04 A3 ?? ?? ?? ??`, byte-verified
  100+ times in the core) combined with the RC4 KSA's signed-modulo-256
  compiler idiom (`81 E2 ?? ?? ?? ?? 79 08 4A 81 CA ?? ?? ?? ?? 42`) and
  the S[i]=i loop shape.
- `OksiStealer_Suite_Support` (weight 1, low): the Getrix VM form, the
  YoutubeDesktop/RangeManag lineage, and the shared wrapper lineage
  (MSVBVM60 + CryptDeriveKey + IExpress together) — context only.

Validation: identification fires on the native core; 0 fires on the
repo's own 3046-file corpus and all cross-family negatives. The wrapper
forms fire only the support rule — by design (see §8).

## 5. Extractor (toolsrc/oksiextractor)

Contract per EXTRACTOR_SPEC.md §3 (`OksiStealer_extractor_output.json`,
`KSEXTRACT:JSONFILE:` marker, exit 0 on completion). Pipeline:

1. **Form detection**: .NET (Getrix VM / YoutubeDesktop anchored forms),
   then the generic wrapper early-outs (VB6 crypter, IExpress SFX — not
   claimed, documented), then the native core path.
2. **RC4 key recovery (cryptographic)**: every embedded C-string
   (6–64 chars) is tried as an RC4 key against the base64 corpus; a key
   wins only on a printable quorum (≥3 of the first 24 strings ≥90%
   printable) — the corpus key is then confirmed by decrypting the whole
   corpus and requiring the Oksi semantics (`os_crypt`, `Local State`,
   `PK11SDR_Decrypt`, `Login Data`, `oski`, `de4mon`). Identification is
   therefore cryptographic + semantic, not cosmetic.
3. **Config classification**: C2/gates (including the plaintext gate
   compiled next to the RC4 key — neighborhood scan), build tokens,
   SQL statements, registry keys, target paths, dynamic API names and
   file names are bucketed and surfaced; NUL-truncated strings are
   reported byte-faithfully.
4. The .NET forms are identified with their boundaries documented.

## 6. IOCs

- `de4mon-p4nel.site/oski/` — C2 gate (plaintext global next to the RC4
  key; corpus build).
- `%s/main.php` — upload endpoint format string.
- `056139954853430408` — per-build RC4 key (corpus build; rotates).
- `1BEF0A57BE110FD467A` — build token.
- `C:\ProgramData\{sqlite3,freebl3,mozglue,msvcp140,nss3,softokn3,
  vcruntime140}.dll` — dropped NSS/sqlite helper set with
  `:Zone.Identifier` marks.
- Assemblies `InternalsVisibleToAttribu.exe` (Getrix-VM form) and
  `RangeManag.exe` (YoutubeDesktop form).

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** the native-core semantic gate
accepted generic browser-chain tokens (`os_crypt` / `Local State` /
`Login Data` / `PK11SDR_Decrypt`) which every browser stealer carries -
the Mars v3 stub's decrypted table passed it (3 chain confirms) and was
claimed as Oksi. Identification now additionally requires the
Oksi-unique campaign tokens (`oski` / `de4mon`) in the recovered corpus;
the Mars stubs print the honest negative ("key recovered but corpus
lacks the Oksi campaign tokens").

`work/validations/oksi-stealer.json` — positives: the native core
(RC4 key + gate + build token + 307 strings decrypted), the Getrix-VM
.NET form and the YoutubeDesktop .NET form. Negatives: the VB6 crypter
and IExpress SFX wrappers (exit 0, `identified:false`, documented
boundaries — shared campaign tooling without an Oksi-specific anchor),
the Mystic build, the Raccoon v2 samples and the repo fixtures — all
exit 0, `identified:false`. YARA: suite fires as documented in §4;
corpus FP scan clean.

## 8. Limitations & known gaps

- The VB6 crypter's payload (encrypted `.text`, CryptDeriveKey chain)
  needs the operator passphrase; not statically decryptable. The IExpress
  SFX payload sits behind the deliberately corrupted CAB header. Neither
  wrapper carries an Oksi-specific static anchor, so neither is claimed
  (the Meduza/AgentTesla-round delivery-form convention).
- The Getrix virtualizer's VM bytecode and the YoutubeDesktop
  application's obfuscated managed logic are identified and their
  metadata surfaced, but not devirtualized.
- The RC4 key brute force assumes the key is embedded as a printable
  C-string (true for this kit); a future build computing the key at run
  time would fall back to the boundary documentation.
- The family's market history (pricing, forums, aliases) is unknown — no
  public research exists; this doc is corpus-derived.
