# BlackGuard Stealer — family reference

BlackGuard Stealer v3.0 is a Russian-market .NET Framework 4.x kit
(C# builder + stub + PHP/MySQL panel) whose builder (console app, assembly
`StringHuing`) embeds the stub (assembly `BrusnikaSHOP`, Costura-fused,
base64-obfuscated strings) as a managed resource named `stub`, patches the
gate domain, writes `build.exe`, then wraps it with the **"VikaRT" native
protector** (`.vika0` section; `Protect32/64.dll` + `VikaRT32/64.dll`
runtimes). Exfiltration is panel-gate based: the stub concatenates its
single config value — the gate URL — with
`files/upgrade.php?user={0}&hwid={1}&antivirus={2}&os={3}&passCount=…` and
multipart-POSTs the log ZIP; a Telegram notifier (`send.php`) lives on the
panel side. The kit was leaked/analyzed on `lamp-ret.club` (thread
`blackguard-stealer-analiz-sliv-paneli-anpak.116` — the builder banner
itself advertises the forum thread). The KillStealers extractor recovers
the gate URL from the `#US` heap of the stub (or the raw wide bytes of the
builder's embedded template) and recognizes VikaRT-protected builds.

## 1. Family overview

* **Name / version:** BlackGuard Stealer v3.0 (self-branded
  `BlackGuard_v3.0` in the stub log banner).
* **Language / runtime:** C# / .NET Framework 4.x (PE32, CLR
  v4.0.30319) builder + stub; native x86/x64 protection runtimes
  (`Protect32/64.dll`, `VikaRT32/64.dll`).
* **Packer:** VikaRT native protector (`.vika0` section — virtualized code
  layer) + base64 string obfuscation in the stub.
* **Panel:** PHP + MySQL ("logs" DB, `files/upgrade.php` gate,
  `send.php` Telegram notifier). Install notes (`Установка.txt`) in
  Russian; default panel creds `admin:admin:admin`.
* **Provenance hint:** the kit itself advertises its own leak thread on
  `lamp-ret.club` (printed by the builder banner).
* **Components:** builder + stub + panel.

Components (corpus root `work/x/blackguard-stealer/blackguard-stealer-7z/
BlackGuard Stealer Builder/`):

| Component | Path | Size | sha256 |
|---|---|---|---|
| Builder (StringHuing) | `Builder/Builder.exe` | 10 158 080 | `8556a420ce8441261c575e1f030ad2d90a69d08bae576f7db921dd727925a291` |
| dnlib (unused by builder, shipped) | `Builder/dnlib.dll` | — | — |
| Stub template (embedded @ file offset 0xab2, resource name `stub`, assembly `BrusnikaSHOP`) | extracted `analysis/_w1b/bg_emb0.bin` | 3 682 767 | recomputed by the analysis |
| Protect32.dll (embedded native, 0x383c81) | `analysis/_w1b/bg_emb1.bin` | 1 333 453 | — |
| Protect64.dll (embedded native, 0x4c954e) | `analysis/_w1b/bg_emb2.bin` | 2 021 222 | — |
| VikaRT32.dll (embedded native, 0x8026bc) | `analysis/_w1b/bg_emb5.bin` | 593 924 | — |
| VikaRT64.dll (embedded native, 0x8936c0) | `analysis/_w1b/bg_emb6.bin` | 1 165 632 | — |
| Panel (PHP) | `Panel/www/**` (gate `files/upgrade.php`, notifier `files/send.php`, UI `panel/`) | — | — |
| DB dump | `Panel/bd.sql` | — | — |
| Video/README | `bandicam 2022-05-12….mp4`, `Установка.txt` | — | — |

## 2. Kit provenance

Ultimate-Stealer-Collection batch: one 7z with the builder (embedded stub
+ native protectors), the full PHP panel tree, DB dump, a build-demo
video (bandicam 2022-05-12) and Russian install notes. The builder banner
prints the **lamp-ret.club leak-thread URL**
(`blackguard-stealer-analiz-sliv-paneli-anpak.116`) — the kit is cracked/
leaked material with no sale-thread of its own. `Установка.txt` documents
PHP 5.6 panel setup and the default creds. No kit-authored YARA/writeup/
extractor existed; deliverables re-derived by fresh static analysis
(including a verified byte-read of the gate slot, executed anchor FP
scans via `analysis/_w1b/fpcheck.py`). TLP:AMBER per the suite header.

## 3. Technical analysis

### Config storage — one `#US` literal: the gate URL

* The shipped victim binary is the stub; its **gate URL** lives in the
  .NET `#US` string heap as a plain UTF-16 literal, default template
  value `http://h163153.srv12.test-hf.su/` — found at file offset
  **0x1c679c** inside the embedded stub of `Builder.exe` (0x1c5cea within
  the extracted stub file). Verified byte-read:
  `d[0x1c679c:0x1c679c+58].decode('utf-16-le') ==
  'http://h163153.srv12.test-hf.su/'`.
* The stub builds report URLs as
  `String.Concat(<gate>, "files/upgrade.php?user={0}&hwid={1}&antivirus={2}&os={3}&passCount={4}&coockieCount={5}&walletCount={6}&telegramCount={7}&vpnCount={8}&ftpCount={9}&country={10}&searche={11}&link={12}")`
  and uploads the log ZIP via multipart POST (`$file =
  $_FILES['file']['name']` in `files/upgrade.php`).
* **No webhook/TG token in the stub** — exfil is panel-gate based; the TG
  token/chatid live in the panel MySQL `telegram` table (`send.php`).

### Builder ↔ stub coupling

The builder loads the managed resource `stub`, prompts for the domain on
stdin (`Enter domain example(https://Lamp-Ret.club/):`), writes
`build.exe`, then invokes the native protectors (P/Invokes `ilp`, `P0`,
`Hook` via `GetProcAddress` from the Protect/VikaRT runtimes,
`GetDelegateForFunctionPointer`). The stub template still carries the
default domain in its `#US` heap, which the protect layer must overwrite.
The exact patch code sits inside the native protect DLLs (obfuscated
export tables), so the byte-level patch mechanism is **inferred, not
proven** (§8).

### Crypto

* **Stub string obfuscation: base64 literals** in the `#US` heap
  (e.g. `XFxCcm93c2Vycw==` → `\Browsers`, `aHR0cDovL2dvb2dsZS5jb20v` →
  `http://google.com/`) — verified by decoding real bytes.
* **Stub second stage:** an encrypted `byte[]` resource (~0xCB850 bytes)
  inside `BrusnikaSHOP.Properties.Resources.resources`, decrypted at
  runtime via `ProtectedData`/DPAPI (`DPAPIDecrypt`) + `BCryptDecrypt`
  (`BCRYPT_AES_ALGORITHM`), plus `EasyDecrypt`/`DecryptWithKey`/
  `AssemblyLoader.ReadFromEmbeddedResources` — AES(CNG BCrypt) + DPAPI
  chain. Key material is runtime/machine-bound (DPAPI), so **no static
  key constants exist**; the chain is marked an assumption (not verified
  by decryption — would require the build host's DPAPI machine key).
* **Final packaging:** VikaRT virtualized layer — no static decryption
  attempted.

### Anti-analysis note

The builder's `#~` metadata is deliberately **tampered** (fake `Valid`
table mask including ENCLog/ENCMap bits, bogus reserved byte 0x0a) — an
anti-decompiler trick that misleads naive metadata parsers (the analysis
parser needed a correction for it).

## 4. YARA suite — `rules/blackguardstealer_suite.yar`

Two rules (v1.0, 2026-12-15, TLP:AMBER), both PE-guarded:

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `BlackguardStealer_Suite` | 3 | `$a1 "BlackGuard_v3.0"` (wide), `$a2 "BrusnikaSHOP"`, `$a3 "files/upgrade.php?user="` (wide) | any of 3 |
| `BlackguardStealer_Suite_Support` | 1 | `bregloiuy`, `StringHuing`, `VikaRT32.dll`, `Awatronix`, `http://h163153.srv12.test-hf.su/` (wide) | 2 of 5 |

Anchor table (from `work/analysis/blackguard-stealer/anchors.json`; FP
scan via `_w1b/fpcheck.py` over blackguard, vulturi, xfile, worldwind,
ork corpora — all 1-file hits only, `upche` rejected as it appears in
FontAwesome.otf):

| Anchor | Context | Weight |
|---|---|---|
| `BlackGuard_v3.0` (banner `================== BlackGuard_v3.0 ==================`) | stub `#US` log banner (wide) | 3 |
| `BrusnikaSHOP` | stub `#Strings` namespace (BrusnikaSHOP / .App.PManager / .FeramoniVpope) | 3 |
| `files/upgrade.php?user=` | stub `#US` report URL prefix (wide) | 3 |
| `bregloiuy` | obfuscated identifier cluster (Garavouy, Lysakipuy, SSonSonSonyy, hguuyy, badalaz, kamaz) | 2 |
| `StringHuing` | builder assembly name | 2 |
| `VikaRT32.dll` (+ `.vika0` section marker) | native protector runtime | 2 |
| `http://h163153.srv12.test-hf.su/` | template default gate (disappears in built stubs; author-infra IOC) | 2 |
| `Awatronix` | obfuscated token | 1 |

**Lineage notes:** no blackguard anchors appear in
`work/demotion_log.json`, and the v0.3 FP matrix records both rules firing
only on the family's own `Builder.exe` — zero cross-family fires either
direction. Design note from the analysis: VikaRT-protected shipped builds
encrypt the .NET body, so the wide/ascii heap anchors will not match
them; the `.vika0` section name is the recommended additional marker for
protected builds (unique in the corpus FP run) — the *extractor*
implements the protected-build branch (§5), while the shipped YARA
support rule carries the `VikaRT32.dll` string marker.

## 5. Extractor — `toolsrc/blackguardstealerextractor`

KillStealers extractor contract: `argv[1]` = sample path; `[BlackGuard]`
progress lines; `BlackGuard_extractor_output.json` in the CWD announced
via `KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even when
`identified:false`), non-zero only for operational failures.

Identification gates / legs:

1. **Builder PE:** `StringHuing` + VikaRT/Protect literals +
   lamp-ret.club leak-thread marker; the embedded template stub's default
   gate is recovered from **raw wide bytes** (both `#US` and whole-file
   wide scans — the same markers sit inside the embedded resource).
2. **Stub PE (unbuilt template or shipped build):** `BlackGuard_v3.0` /
   `files/upgrade.php?user=` / `BrusnikaSHOP` markers; the **gate URL** =
   the `#US` string matching `^https?://[A-Za-z0-9.\-_]+/?$` (scheme://
   host, optional trailing slash, no path — the endpoint path is
   concatenated in code), corroborated by the endpoint string.
3. **VikaRT-protected build (no CLR):** recognized via the `.vika0`
   section — variant `protected_build`, config noted as encrypted
   (low-confidence identification).
4. **Non-matching files:** identify nothing, exit 0 (melt-stub negative
   control documented in §7).

JSON output shape: shared `grabberkit.Report` — `tool, version,
input{path,size,sha256}, family, identified, components[] (builder /
stub / protected_build), config{fields: gate_url}, iocs{gates},
artifacts[], notes`. No statically recoverable config crypto exists
(strings base64; second stage DPAPI/BCrypt machine-bound). Static
parsing only; never executed; no network; no writes outside the CWD JSON.
Provenance note from the validation record: this extractor was written on
a **retry** (a previous implementation agent had left the directory
empty).

## 6. IOCs

| IOC | Kind | Source |
|---|---|---|
| `https://lamp-ret.club/r/blackguard-stealer-analiz-sliv-paneli-anpak.116/` | kit-leak forum thread (advertised by the builder banner) | `Builder.exe` `#US` |
| `http://h163153.srv12.test-hf.su/` | template default gate (author infra) | stub `#US` (template) |
| `namecrackbd` / `cV0hP8bR6imK9k` (`mysql:dbname=namecrackbd;host=localhost`) | panel DB credentials | `Panel/www/panel/pages/a_logs.php` |
| `admin:admin:admin` | panel default credentials | `Установка.txt` |
| `bitpapa.com`, `ton.org`, `block.io` | crypto-domain list (resource `upche` in stub `.resources`) | stub embedded resources |
| `Protect32.dll` / `Protect64.dll` / `VikaRT32.dll` / `VikaRT64.dll` | embedded native DLL names | `Builder.exe` `#US` |
| `https://api.telegram.org/bot<token>/sendMessage` | panel notify API (token from DB) | `files/send.php` |
| `.vika0` | VikaRT-protected build section artifact | native protectors |

Per-build operator-controlled value (do not block-list blanks): the gate
domain (single config field).

## 7. Validation record

From `work/validations/blackguard-stealer.json` (target
`work/x/blackguard-stealer/blackguard-stealer-7z/BlackGuard Stealer
Builder/Builder/Builder.exe`):

* **Result:** exit 0, `identified: true`; IOC gate
  `http://h163153.srv12.test-hf.su/` (template default) recovered from
  raw wide bytes; the extracted stub (`analysis/_w1b/bg_emb0.bin`,
  `BrusnikaSHOP` assembly) identified as stub with the same gate from its
  own `#US` slot (entry US@10935).
* **Operator-gate leg** (no shipped built stub in corpus): exercised on
  a synthetic copy with the gate slot swapped to
  `http://blackguard-op.example.ru/` via `#US` re-encode — gate + IOC
  recovered.
* **Protected-build leg:** exercised on a synthetic native wrapper —
  identified, variant `protected_build`, config noted encrypted.
* **Negative control:** melt stub → `identified:false`, exit 0.
* `go build` + `go vet` clean (`built: true`).

## 8. Limitations & known gaps

1. **Builder→stub domain patch not statically proven:** the patch is
   executed by `Protect32/64.dll` or `VikaRT32/64.dll` (builder P/Invokes
   `ilp`, `P0`, `Hook`); export tables are obfuscated, so whether the
   patch happens before or inside the native layer is unresolved.
2. **Encrypted second stage undecryptable statically:** the ~0xCB850-byte
   resource is DPAPI machine-bound + BCrypt AES; the likely resource name
   `BrusnikaSHOP.mercy` (builder literal) is unverified.
3. **VikaRT builds are YARA-blind** for the heap anchors (encrypted .NET
   body) — only the `.vika0` section marker / extractor branch covers
   them, at reduced confidence.
4. **Tampered `#~` metadata** (fake Valid mask) in the builder breaks
   naive metadata parsers — any re-analysis tooling must expect the
   anti-decompiler trick.
5. No shipped/victim build exists in the corpus; the operator-gate leg
   is validated on a synthetic `#US` re-encode only.
