# Krysa Mini Stealer — family reference

Krysa Mini Stealer ("krysa" = "rat" in Slavic languages) is a Rust
(edition 2024) credential-stealer *kit* shipped as a single ~13 MB static
x64 Windows GUI executable plus its **full Rust source tree** (47 files).
The stub is size-optimized (no packer, no .NET, no overlay) and covers
Chromium (DPAPI + AES-GCM), Firefox (`key4.db` + 3DES/SHA1/PBKDF2), a
**Chrome App-Bound Encryption bypass via a 176 KB injected shellcode on a
hidden desktop**, Discord/Telegram/FTP/VPN/gaming targets, wallets,
seed-phrase hunting, clipboard and screenshots. Exfiltration is Telegram Bot
API and/or Gofile, hand-rolled over WinInet with custom user agents
(`GofileUploader/1.0`, `TelegramUploader/1.0`). The operator config is
implanted by an external builder as `base64(JSON)` space-padded into a
1664-char literal slot (`implanted_Settings`); the shipped exe still holds
the stock alphabet placeholder, i.e. it is an **unconfigured stub** — no
live actor IOC exists. The extractor scans for the slot, decodes the JSON
(no crypto), and reports the five weight-3 UA/boundary constants as
family identification.

## 1. Family overview

* **Brand:** "Krysa Mini Stealer"; the corpus provides both the shipped
  (unconfigured) stub and the complete source, so every behavior below is
  **source-verified**, not just string-inferred.
* **Language/runtime:** Rust edition 2024, native x64, `windows_subsystem =
  "windows"` (GUI subsystem). Build profile: `opt-level='z'`, `lto=true`,
  `codegen-units=1`, `panic='abort'`, `strip=true`.
* **Packer:** none — single ~13 MB static exe; PE layout (hand-parsed):
  machine 0x8664, 6 sections (`.text` raw 0x400/0x5af800, `.rdata`
  0x5afc00/0x65b200, `.data` 0xc0ae00/0x800, `.pdata` 0xc0b600/0x53e00,
  `.rsrc` 0xc5f400/0x3c000, `.reloc` 0xc9b400/0x4a00), **no overlay**,
  native (no CLR; winapi/WinInet imports).
* **Feature set (source tree):** Chromium cookies/logins/cards/autofill/
  history/downloads/extensions via DPAPI+AES-GCM; Gecko/Firefox via
  `key4.db` + 3DES/SHA1/PBKDF2; **Chrome App-Bound Encryption bypass** via
  `Injector_f` (176 KB injected shellcode + hidden desktop); Discord tokens
  (leveldb regex + local-state decrypt); Telegram session steal; FTP
  clients; VPN; gaming; crypto wallets; seed-phrase file hunter; clipboard;
  screenshot; target package (`system_info.json`); country lookup via raw
  TCP to `ipwho.is:80`.
* **Exfil:** Telegram Bot API (`api.telegram.org/bot<token>/sendDocument`)
  and/or Gofile (`upload.gofile.io/uploadFile`) — both hand-rolled over
  WinInet with custom user agents. No webhook, no panel.
* **Lineage (LOW confidence, marked as such):** module naming
  (`Extractors_f`, `_s.rs` suffixes, `TargetPackage`, `system_info.json`,
  `ipwho.is`) strongly resembles the Rust "Creal/Lumma-style" kit template —
  a similarity claim, not proven descent.
* **Components inventory:**

| component | path | size | sha256 |
|---|---|---|---|
| shipped stub (UNCONFIGURED) | `x/krysa-mini-stealer/krysa-mini-stealer-zip/Krysa Mini Stealer/krysa-mini.exe` | 13 237 760 B | `18085b5a03d2f8ed4abd37dcd791ae2d04cd51e075d0c88e35595c163177ef7d` |
| full Rust source | `x/source-codes/krysa-mini-source-zip/KRYSA_MINI_SOURCE/` | 47 files | per-file hashes in `analysis/_w4c/krysa_source_hashes.txt` |
| ABE shellcode | `src/Extractors_f/Browsers_f/Injector_f/chromium_shellcode.bin` | 176 230 B | `ddca4f3d1fc7ab22b34f76a18d312200e743b1a8f3c39439b6708a2a9bd8322b` |
| entrypoint/config carrier | `src/main.rs` | 4.5 KB | see source sidecar |
| upload logic | `src/Utils_f/http_req_s.rs` | — | see source sidecar |

No builder binary in corpus — the builder is implied external (it implants
`implanted_Settings`).

## 2. Kit provenance

The material arrived in the Ultimate-Stealer-Collection batch as a rare
**source+binary pair**: the shipped `krysa-mini.exe` under
`x/krysa-mini-stealer/krysa-mini-stealer-zip/` and the full source tree
under `x/source-codes/krysa-mini-source-zip/KRYSA_MINI_SOURCE/`. No sale
threads, channels, author credits or license strings exist anywhere in the
source or binary — attribution is limited to the "Krysa" brand name itself.
The crate dependencies (`Cargo.toml`: aes-gcm, des, pbkdf2, sha1/2,
tokio-tungstenite, rusqlite, turbojpeg, windows/winapi) are the shipped
source's own; the analysis verified the binary against the source (the
shellcode byte-identical, config slot offsets matching).

`TargetPackage` / `system_info.json` code appears borrowed from the
open-source "TargetPackage" system-info crate — not a family
differentiator.

## 3. Technical analysis

### Config storage and format — exact

* **Location:** `const implanted_Settings: &str` at `src/main.rs:43` — a
  1664-char literal slot. In the shipped exe the slot sits at **file
  offset 0x5b2e48** (inside `.text` raw range), still holding
  `ABCDEFGHIJKLMNOPQRSTUVWXYZ` × 64 — the stock placeholder, proof the sample
  is unconfigured.
* **Encoding:** `base64(UTF-8 JSON)`. `main.rs:16-23`: take the literal,
  truncate at the first space, base64-decode, `serde_json::from_str`. The
  builder keeps the slot length by padding with spaces (handled by the
  truncation).
* **Schema (7 sections, 24 fields):**

```
data_options:         target_package, seedphrases, clipboard, screenshot
application_options:   extract_discord, extract_telegram, extract_crypto,
                       extract_ftp, extract_vpn, extract_gaming        (bools)
browser_options:       extract_cookies, extract_downloads, extract_logins,
                       extract_cards, extract_autofill, extract_history,
                       extract_extensions                             (bools)
file_options:          extract_common_files
upload_options:        upload_gofile, upload_telegram
bot_options:           bot_token, bot_chat_id                          (str)
gofile_options:        gofile_token, gofile_folder_id                  (str)
```

* The JSON field-name literals are embedded in the exe as one contiguous
  `.rdata` cluster at **0x8608c0**
  (`data_options target_package seedphrases … gofile_folder_id`).
* **Config crypto: NONE** — base64 is an encoding, not encryption; no key
  material exists.

### Victim-data crypto (source-verified, `Decryptors_f/`)

* `Chromium_s.rs`: `CryptUnprotectData` (DPAPI) on `Local State`
  `os_crypt.encrypted_key` (5-byte prefix dropped; Chromium_s.rs:125-127),
  then AES-256-GCM (`aes_gcm::Aes256Gcm`) per value.
* `Gecko_s.rs`: `key4.db` master key; 3DES-EDE (`TdesEde3`), SHA1 digest,
  `pbkdf2_hmac` — the classic Firefox logins.json chain.
* `Injector_f`: App-Bound Encryption key extraction by injecting
  `chromium_shellcode.bin` (176 230 B; head
  `e8 00 00 00 00 59 49 89 c8 56 48 89 e6 48 83 e4 f0 48 83 ec 30 48 89 4c 24 20 48 83 6c 24 20 05`)
  into the browser process launched on a hidden desktop
  (`Utils_f/hiddendesktop_s.rs`).
* Staging (`extractors_motherboard_s.rs`): `%TEMP%\[<CC>]<26 alnum>`.

### Exfil chain

`api.telegram.org /bot<token>/sendDocument` (multipart boundary
`-----------------------------TelegramBoundary`, caption "File uploaded via
Windows API") and `upload.gofile.io /uploadFile` (form fields token +
folderId) — custom WinInet user agents `TelegramUploader/1.0` /
`GofileUploader/1.0`; country via raw TCP `ipwho.is:80`.

## 4. YARA suite — `rules/krysamini_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family = "Krysa
Mini Stealer"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `KrysaMini_Suite` | 3 (high conf.) | Any of the five corpus-unique constants: `GofileUploader/1.0`, `TelegramUploader/1.0`, `-----------------------------TelegramBoundary`, `File uploaded via Windows API`, `Failed to serialize target package: ` | MZ and 1-of-5 |
| `KrysaMini_Suite_Support` | 1 (low conf.) | 2-of-4: ABE shellcode head (32-byte hex), `gofile_folder_id`, `ipwho.is`, alphabet×64 stock-slot placeholder | MZ and 2-of-4 |

Anchor table (all verified in the shipped exe **and** in source; FP =
whole-corpus `rg -a -F` over `/home/z/my-project/work/x`, 17k files):

| anchor | kind | exe offset | weight | placement |
|---|---|---|---|---|
| `GofileUploader/1.0` (WinInet UA) | string | 0x895df8 (+http_req_s.rs:26) | 3 | Suite |
| `TelegramUploader/1.0` (WinInet UA) | string | 0x896278 (+http_req_s.rs:248) | 3 | Suite |
| `-----------------------------TelegramBoundary` | string | 0x8962d0 (+rs:283) | 3 | Suite |
| `File uploaded via Windows API` (tg caption) | string | 0x896361 (+rs:295) | 3 | Suite |
| `Failed to serialize target package: ` | string | 0x860940 (+rs:187) | 3 | Suite |
| ABE shellcode head (32 B hex) | hex | 0x86767b + `chromium_shellcode.bin` | 2 | Support — public PoC-derived shellcode, must AND |
| `gofile_folder_id` (serde field) | string | 0x896d53 | 2 | Support |
| `ipwho.is` | string | 0x860628 | 1 | Support — generic geo infra |
| alphabet ×64 (stock slot) | string | 0x5b2e48 | 1 | Support — unconfigured-stub locator |
| `upload.gofile.io` | string | 0x895e0b | 1 | not scored — shared with sirkeira/shadowsniff |

Lineage notes (demotions / cross-family fires):

* **No entries for this family in `work/demotion_log.json`** — all five
  weight-3 anchors were corpus-unique in the whole-corpus scan (explicit
  spot-checks vs sirkeira, shadowsniff and kry: zero hits; only
  `upload.gofile.io` cross-hits those families, so it is never scored).
* The suite header documents the demoted-to-support anchors: the ABE
  shellcode head (public PoC lineage — identifies the *technique*, not the
  family), `ipwho.is` (generic infra) and the alphabet placeholder (generic
  bytes) — all appear only in the supporting rule and never identify alone.
* Cross-family fires recorded in the v0.3 FP matrix for
  `krysa-mini.exe` (inbound, both expected technique-level overlaps):
  * `AuraStealer_Morphed_Code_Heuristic` — generic morphed-stealer heuristic
    (XMM `movaps` stack-string decryptor density).
  * `META_WALLET_EXTENSION_HUNT` (Meta suite, "stub-tactic") — wallet
    extension targeting marker (Phantom IndexedDB + Discord token regex);
    the Krysa stub's extension hunter matches the same tactic.

## 5. Extractor — `toolsrc/krysaminiextractor` (binary: `extractors/KrysaMini`)

```
Usage:   krysaminiextractor <sample-path>
Output:  [KrysaMini] progress lines on stdout
         KrysaMini_extractor_output.json written to the CWD and announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also when not family); non-zero only for
         operational failures
```

Go; static parse only (never executed, no network, no writes outside the
CWD JSON artifact).

Identification and extraction:

1. **Identify** via the anchor table above; the five weight-3 constants
   (custom UAs, boundary, caption, error constant) plus `gofile_folder_id`.
2. **Config slot** located by **scan** (not fixed offset — the slot length
   is a compile-time const that can move between builds): scan for base64
   runs `[A-Za-z0-9+/]{40,}`, base64-decode (pad `=`), JSON-parse, keep the
   dict that has the krysa section keys (`upload_options` / `bot_options` /
   `gofile_options`).
3. **Variant branches:** alphabet×64 slot intact ⇒ `unbuilt_stub`
   (unconfigured kit, no live IOC); decoded config ⇒ `built_sample` with
   the 24 fields (`bot_token`, `bot_chat_id`, `gofile_token`,
   `gofile_folder_id` + 20 toggles). Source legs: `main.rs` with the stock
   `implanted_Settings` literal ⇒ `unbuilt_source_template`;
   `http_req_s.rs` ⇒ `kit-source` (UA components).
4. The ABE shellcode is located by its 32-byte head and hashed in place
   (sha256 verified against `chromium_shellcode.bin`, byte-identical).

JSON output shape: `tool, version, input, family, identified, components[],
config{bot_token, bot_chat_id, gofile_token, gofile_folder_id, config_slot,
…toggles}, iocs{other[]}`.

## 6. IOCs

**No live actor IOC** — the shipped stub is unconfigured (alphabet
placeholder intact), so no bot token / webhook / Gofile token exists in
kit material. Infrastructure-only:

| kind | value | source file |
|---|---|---|
| telegram API | `api.telegram.org` `/bot<token>/sendDocument` | `src/Utils_f/http_req_s.rs:256,276` |
| exfil host | `upload.gofile.io` `/uploadFile` (fields: token, folderId) | `src/Utils_f/http_req_s.rs:41,47` |
| geo API | `ipwho.is:80` raw TCP GET | `src/Extractors_f/extractors_motherboard_s.rs:20-24` |
| embedded shellcode | `chromium_shellcode.bin` sha256 `ddca4f3d…d8322b` (176 230 B) | `src/Extractors_f/Browsers_f/Injector_f/` |
| config-slot marker | `ABCDEFGHIJKLMNOPQRSTUVWXYZ`×64 @ 0x5b2e48 (flags unconfigured stubs) | `krysa-mini.exe` |

## 7. Validation record

From `work/validations/krysa-mini.json` (extractor validation, real corpus
target):

* **Target:** the shipped `krysa-mini.exe` (13.2 MB Rust x64, no packer) —
  `identified: true`, `exit 0`, built: true; identified via **all five
  weight-3 anchors** + `gofile_folder_id`; the ABE shellcode located by its
  32-byte head and hashed in place — sha256 matches
  `chromium_shellcode.bin` byte-identically (176 230 B).
* Config slot located by scan at 0x5b2e48 (exactly per analysis) holding the
  stock alphabet ×64 ⇒ `unbuilt_stub` (unconfigured kit, no live IOC; infra
  IOCs `api.telegram.org` / `upload.gofile.io` / `ipwho.is` reported).
* **Extraction leg validated on a builder-implanted patched copy** of the
  real exe (base64(JSON) + space pad in the slot, exactly per the W4-c
  vector): `built_sample` with all 24 fields recovered
  (`bot_token=123456:AAHTEST-TOKEN-VECTOR`, `bot_chat_id=-100999`, Gofile
  token/folder + 20 toggles) — matching `main.rs` decode logic.
* **Source legs:** `main.rs` → `unbuilt_source_template`; `http_req_s.rs` →
  `kit-source`.
* **Negative controls:** a Go toolchain binary and `kry babababa.py` → not
  identified, `exit 0`.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **Builder binary not in corpus** — the implant mechanics (length
   preservation, space padding) are inferred from `main.rs` truncation
   behavior and verified only via simulation on a local patched copy of the
   real exe; no shipped built sample exists.
2. **Slot-length assumption:** if a deployed build re-links with a shorter
   `implanted_Settings` literal (the 1664-B length is a compile-time
   const), the slot moves/resizes — the extractor scans instead of using
   the fixed offset, so it stays robust either way, but this has not been
   tested against a real re-linked build.
3. **No victim-data crypto exercised:** no ciphertext exists in the corpus
   to exercise the DPAPI/AES-GCM/3DES chains — those are source-verified
   only (the config base64 chain *is* exercised end-to-end).
4. **Creal-template relationship unproven** — the Rust kit-template
   similarity (LOW confidence) is not descent-proof; no anchor-level
   linkage was established.
5. **Shared-infra ceiling:** `upload.gofile.io` is shared with sirkeira and
   shadowsniff; `ipwho.is` and the ABE shellcode are generic/public.
   A Krysa build with re-branded UA/boundary/caption constants would fall
   below the identification threshold.
