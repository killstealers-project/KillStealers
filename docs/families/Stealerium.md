# Stealerium — family reference (v1 "main" + v2 "Telegram")

Stealerium is the open-source C#/.NET Framework stealer kit
(GitHub `Stealerium/Stealerium`) that **defines the `ENCRYPTED:`/PBKDF2
archetype** reused across a whole lineage of later kits. Two generations are
in the corpus, both **source-only** (no compiled PEs ship): **v1 "main"** —
a Discord-webhook stealer with a console CLI builder on Mono.Cecil — and
**v2 "Telegram"** (internal version string `v3.7.0`) — the Telegram-exfil
rewrite with a WPF builder that also injects stealth resources (fake svchost
version info, `Resources.SVC_*`/`Resources.SYS_*`). The kit's crypto chain
(AES-256-CBC over `ENCRYPTED:<base64>` literals, PBKDF2-HMAC-SHA1 key/IV from
a 35-byte password + 36-byte salt) is byte-identical across v1, v2, the
**Phantom** compiled fork, and **UnixStealer V2** (cracked Zalupa — itself a
Stealerium fork). One extractor covers both generations; the crypto chain
was verified by decrypting real source byte arrays
(`?token=0429cbf2316b8e33` et al.).

## 1. Family overview

* **Lineage**: open-source Discord-webhook stealer, GitHub
  `Stealerium/Stealerium`; known forks reuse its crypto (checked in-corpus:
  `x/phantom` = Stealerium fork — shares salt + `ENCRYPTED:` + `Stealerium`
  token; see also `docs/families/PhantomStealer.md` and
  `docs/families/UnixStealer.md` §3 for the wider constant family).
* **Versions covered**:
  * **v1 "main"** — Discord-webhook exfil, stub WinForms/Win32, builder is a
    console CLI on .NET (Mono.Cecil).
  * **v2 "Telegram"** — the Telegram-exfil rewrite of the same repo family;
    stub .NET Framework 4.x, builder WPF (Mono.Cecil); internal version
    string `"v3.7.0"`.
* **Language/runtime**: C# .NET Framework 4.x stubs; .NET builders
  (console CLI for v1, WPF for v2). **Packer: none** (Costura/Fody only in
  forks such as Phantom). CI-built via GitHub Actions (`dotnet.yml`).
* **Components inventory** — both corpora are **source-only**:

| component | path (in corpus) | size | sha256 |
|---|---|---|---|
| v1 stub source | `work/x/source-codes/stealerium-main-zip/Stealerium-main/Stub/` (91 .cs) | — | n/a (source) |
| v1 builder source | `…/Stealerium-main/Builder/` (4 .cs + csproj) | — | n/a (source) |
| v2 stub source | `work/x/source-codes/stealeriumv2-main-zip/Stealeriumv2-main/Stealerium.Stub/` (~100 .cs) | — | n/a (source) |
| v2 builder source (WPF) | `…/Stealeriumv2-main/Stealerium.Builder/` (Build.cs, Crypt.cs, MainWindow.xaml*, Telegram.cs) | — | n/a (source) |
| v2 builder logo | `…/Stealerium.Builder/Resources/STEALERIUM.png` | — | — |

The v1 builder expects `Stub\stub.exe` compiled from source at build time.
No compiled PEs exist in either corpus.

* **Capability set** (config-gated): browser grab (Chromium/Gecko, DPAPI +
  AES-GCM/NSS), webcam screenshot, keylogger (KeyloggerServices array),
  BTC/ETH/LTC clipper, file grabber (GrabberSizeLimit 5120 KB v1 / 500×1024 v2,
  GrabberFileTypes categories), anti-analysis, startup, debug flag, mutex.

## 2. Kit provenance

Ultimate-Stealer-Collection kit entries: the two source zips
(`stealerium-main-zip`, `stealeriumv2-main-zip`) — straight GitHub repo
snapshots of the open-source project (README + `dotnet.yml` CI badge
in-corpus). Actor hints: the v1 stub embeds an **anonfile.com API token**
(`?token=0429cbf2316b8e33`) — the kit author's own API key (see §6); the v2
README carries sale-channel drama accusing `@Teal_c`/`kgnfth` of scamming.
No license/price material beyond the open-source repo; no panel (the kit is
builder+stub only). Nothing kit-authored (YARA/extractor) shipped — all
deliverables were re-derived by fresh static analysis; the crypto chain was
verified against real source byte arrays
(`work/analysis/_w1a/verify_stealerium.py`).

## 3. Technical analysis

### Config storage — exact

* **Location (both generations)**: static class `Stealerium.Config` (v1) /
  `Stealerium.Stub.Config` (v2) `.cctor` `ldstr` literals. The builder walks
  the `Config` cctor instructions with **Mono.Cecil** and replaces every
  `--- Key ---` literal with the operator value
  (v1 `Builder/Modules/build/build.cs:63-85`; v2 `Stealerium.Builder/Build.cs:65-92`),
  writing `Stub\build.exe` (v1) / the patched output (v2).
* **v1 format — 13 placeholder slots** + fixed literals:
  `Webhook` (ENCRYPTED:), `Debug`, `AntiAnalysis`, `Startup`, `StartDelay`,
  `WebcamScreenshot`, `Keylogger`, `Clipper`, `Grabber`, `Mutex` (20-char
  random A-Z0-9), `ClipperBTC`, `ClipperETH`, `ClipperLTC` (all ENCRYPTED:).
  Feature flags are `"1"`/`"0"` strings. Fixed constants in the same class:
  Version, Avatar, Username, KeyloggerServices/BankingServices/
  CryptoServices/PornServices/SocialServices arrays, GrabberSizeLimit=5120,
  GrabberFileTypes.
* **v2 format — 14 slots**: `TelegramAPI` (ENCRYPTED:), `TelegramID`
  (ENCRYPTED:), `Debug`, `AntiAnalysis`, `Startup`, `StartDelay`,
  `WebcamScreenshot`, `Keylogger`, `Clipper`, `Grabber` (plain `"1"/"0"`),
  `Mutex` (20-char A-Z0-9 random), `ClipperBTC/ETH/LTC` (ENCRYPTED:).
  Fixed: `Version="v3.7.0"`, service arrays, GrabberSizeLimit=500*1024,
  GrabberFileTypes. **Stealth step (v2 builder only)**:
  `AddStealthResources` injects fake svchost version info and resources
  `Resources.SVC_START/SVC_STOP/SVC_PAUSE/SVC_RESUME/NET_CONNECT/
  UPDATE_CHECK/SEC_SCAN`, `Resources.SYS_*`, `Resources.AppIcon`,
  `Resources.Manifest`.
* In a built victim sample the values live as plain `ldstr` in the `Config`
  cctor — webhook/clipper/telegram values wrapped as `ENCRYPTED:<base64>`,
  decrypted at runtime by `Config.Init()`/`InitAsync()` →
  `StringsCrypt.DecryptConfig`.

### Crypto (verified on real bytes, identical in v1 and v2)

| item | value |
|---|---|
| algorithm | AES-256-CBC, PKCS7 |
| KDF | PBKDF2-HMAC-SHA1, 1000 iterations, password 35 B, salt 36 B; one derived stream `dk`, key = dk[0:32], IV = dk[32:48] |
| password (CryptKey) | `;&KF!M!h8^iT:<)a?~mXeN*~o?gN[v@rQ=B` = `3b 26 4b 46 21 4d 21 68 38 5e 69 54 3a 3c 29 61 3f 7e 6d 58 65 4e 2a 7e 6f 3f 67 4e 5b 76 40 72 51 3d 42` |
| salt (SaltBytes) | `f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy` = `66 33 6f 33 4b 2d 31 31 3d 47 2d 4e 37 56 4a 74 6f 7a 4f 57 52 72 3d 28 74 4e 5a 42 66 4b 2b 62 53 37 46 79` |
| derived key (deterministic) | `475f6e68e30d296766cc730b6c882653a5eb9a04031812ff0426d081f1fc86bd`, IV `54f5712a1b6304a9bce604684434bc81` — same for every sample |

Verified decryptions (real source byte arrays, `_w1a/verify_stealerium.py`):
AnonApiToken → `?token=0429cbf2316b8e33`; Avatar →
`https://user-images.githubusercontent.com/45857590/138568746-1a5578fe-f51b-4114-bcf2-e374535f8488.png`;
Username → `Stealerium`; v2 Paths.cs arrays → `\Chromium\User Data\` /
`\Google\Chrome\User Data\`; v2 SystemInfo.cs array → `http://icanhazip.com`.
Firefox logins use standard NSS 3DES/AES (per-victim, not config crypto).
Caveat (v2): several `Decrypt(new byte[]{...})` arrays are 7/26 bytes —
non-block-multiples that would throw in real AES-CBC (dead/buggy code kept
from an obfuscator pass; their plaintexts survive in trailing comments,
e.g. `// https://discordapp.com/api/v6/users/@me`).

### Builder↔stub coupling summary

```
v1: CLI builder (Mono.Cecil) --replace "--- Key --->value"--▶ Stub\build.exe   (Discord webhook exfil)
v2: WPF builder (Mono.Cecil) --replace placeholders + inject stealth resources--▶ built stub  (Telegram sendDocument exfil)
```

## 4. YARA suites — `rules/stealeriummain_suite.yar` + `rules/stealeriumv2main_suite.yar`

Two files (one per generation), each a **single weight-2 / medium-confidence
rule** with a PE guard and a 2-of-N combined condition — by design, because
the source-only corpus offers **no family-exclusive binary-present anchor**:

| Rule file | Rule | Weight | Condition | Anchors |
|---|---|---|---|---|
| `stealeriummain_suite.yar` | `StealeriumMain_Suite` | 2 | PE ∧ 2 of 5 | `Stealerium`, salt, `--- Webhook ---`, `ENCRYPTED:`, `builder connected successfully` |
| `stealeriumv2main_suite.yar` | `Stealeriumv2Main_Suite` | 2 | PE ∧ 2 of 5 | `--- TelegramAPI ---`, salt, `Resources.SVC_START`, `Stealerium.Stub`, `816786760:AAEuascASCwq54ZqfAxe9vcsg` |

Anchor tables (from the two anchors.json files):

| anchor | context | weight | family-exclusive? |
|---|---|---|---|
| `Stealerium` (v1) / `Stealerium.Stub` (v2) | namespace + csproj; also in Phantom stub.exe | 2 | **no — lineage marker** (v1/v2/Phantom) |
| `f3o3K-11=G-N7VJtozOWRr=(tNZBfK+bS7Fy` | PBKDF2 salt in StringsCrypt.cs + builder crypt | 2 | **no — lineage crypto** (v1+v2+Phantom) |
| `--- Webhook ---` | v1 Config.cs RELEASE placeholder set | 2 | yes — 0 FP in 12 scanned families (unbuilt stubs only) |
| `builder connected successfully` | v1 Builder/Program.cs CLI banner (`✅ *Stealerium* builder connected successfully!`) | 2 | yes — no FP |
| `--- TelegramAPI ---` | v2 Config.cs placeholders (with `--- TelegramID ---`) | 2 | no — **v2 + Phantom fork** (v1 uses `--- Webhook ---`) |
| `Resources.SVC_START` | v2 Build.cs AddStealthResources fake Windows-service resource names | 2 | yes — zero FP in 12 families (v2 builder output only) |
| `816786760:AAEuascASCwq54ZqfAxe9vcsg` | v2 Config.cs DEBUG-default Telegram token (unconfirmed live) | 1 | yes — exact string, zero FP |
| `ENCRYPTED:` | value prefix for webhook/clipper/telegram values | 1 | **no — generic Discord-stealer convention** |

**Lineage notes.** `work/demotion_log.json` has **no stealerium entry** — no
anchor was demoted; instead the *suite headers* pre-emptively quarantine the
lineage-shared anchors (`Stealerium`, the salt, `ENCRYPTED:`,
`--- TelegramAPI ---`, `Stealerium.Stub`) to the combined-weight-2 rules that
never identify on a single shared string (the header cross-family notes list
them explicitly). FP matrix (`work/fp_matrix.json`): both suites fire on
`work/x/phantom/phantom-7z/Phantom/Stub/stub.exe` — **the expected
cross-family fire**: Phantom is a *compiled Stealerium-v2 fork* carrying the
same placeholders/salt/namespace, and its own
`PhantomStealer_Stealerium_Lineage` rule fires on the same file in
agreement. Incoming fires on *our* corpus:
`REDLINE_WALLET_PARSER_CONFIG` on both generations' `Target/Wallets.cs`
(generic wallet-list heuristic on shared ecosystem target lists).

## 5. Extractor — `toolsrc/stealeriumextractor` (binary: `extractors/Stealerium`)

```
Usage:   extractors/Stealerium <sample-path>
Output:  [Stealerium] progress lines on stdout
         Stealerium_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (ECMA-335 CLI metadata reader). One
extractor covers the family group — Stealerium main + V2 — and implements
the `ENCRYPTED:`/PBKDF2 archetype shared with the PhantomStealer/UnixStealer
V2 lineage. Static parse only; the sample is never executed.

**Identification gates**: PE ∧ .NET assembly ∧ CLI metadata parse ∧ a
`Stealerium` marker in the `#Strings` heap. The placeholder family and
`ENCRYPTED:` values alone are explicitly *shared lineage*, not family IDs.

**What it extracts** (v1 and v2 builds alike):

* `#US` heap dual-walk (ASCII + UTF-16 user strings), then per string:
  * `--- Key ---`-shaped (`^---[ A-Za-z0-9_]+---$`) → `placeholder_fields`
    (variant `unbuilt_stub`).
  * `ENCRYPTED:<base64>` → base64-decode → AES-256-CBC decrypt (PKCS7) →
    `encrypted_values[{field, base64, plaintext, decrypted}]`; field names
    are inferred from plaintext shape (Discord webhook → `Webhook`, TG token
    → `TelegramToken`, chat id → `TelegramChatId`, `bc1`/`1…` → `ClipperBTC`,
    `0x…` → `ClipperETH`).
  * Plain TG token / webhook / chat id strings → IOCs directly.
* **Key material**: prefers the sample's own
  `<PrivateImplementationDetails>` CryptKey/SaltBytes arrays (a scan for the
  35-byte `;&KF…` printable run; salt then falls back to the kit constant),
  else the kit-generation lineage constants — noted in the crypto block as
  "recovered from the sample" vs "kit constants (not found in sample)". The
  constants are never used for identification on their own.
* Variants: `unbuilt_stub` (placeholders intact) / `built_sample`
  (`ENCRYPTED:` values present, decrypted with the PBKDF2/AES chain).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, config{fields{}, encrypted_values[],
placeholder_fields[]}, config_notes, crypto[{scheme, kdf, notes}],
iocs{…}, notes`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| **anonfile API token** | `?token=0429cbf2316b8e33` — the kit author's own API key, embedded AES-encrypted and decrypted during verification | v1 `Stub/Modules/Implant/StringsCrypt.cs:31-35` |
| v1 DEBUG default webhook | `ENCRYPTED:Z6wDfv2IxQbZmN3X8dQv3iFnArjC+Xh8XT65VFx/ST+…` (`Config.cs:40`) — **does not decrypt under the current kit key** (older/foreign key); **do not treat as live** | v1 `Stub/Config.cs` |
| v2 DEBUG defaults | `TelegramAPI=816786760:AAEuascASCwq54ZqfAxe9vcsg`, `TelegramID=19978214749` (`Stealerium.Stub/Config.cs:14-16`) — plausibly token-shaped but placeholder-like; **unconfirmed** (would fail Telegram auth) | v2 Config.cs |
| public-IP service | `http://icanhazip.com` (kit's IP lookup, not C2, low value) | v2 SystemInfo.cs |
| kit avatar | `https://user-images.githubusercontent.com/45857590/138568746-…png` | v1 StringsCrypt.cs arrays |
| config-supplied | operator webhook (v1) / TelegramAPI+TelegramID (v2) + clipper addresses, per build | builder input |

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** the `#US` string loop panicked
slicing `b64[:8]` on a user-string equal to the bare `ENCRYPTED:` prefix
(found on Phantom's Stub/stub.exe - a Stealerium-derivative build).
The slice is clamped first; the file now completes and identifies
(variant `unbuilt_stub`, 19 placeholders).

**Validation record pending** — no `work/validations/stealerium-main.json`
or `work/validations/stealeriumv2-main.json` exists for this family, so no
extractor-run record (target/result/negative controls) can be reported here
and none is invented. What *is* on record, from the analysis side
(`work/analysis/stealerium-main` + `stealeriumv2-main`):

* crypto chain proven by decrypting **real source byte arrays**
  (`_w1a/verify_stealerium.py`): AnonApiToken → `?token=0429cbf2316b8e33`,
  Avatar → the GitHub URL, Username → `Stealerium` (v1); browser-path arrays
  → `\Chromium\User Data\`, `\Google\Chrome\User Data\`, and SystemInfo
  array → `http://icanhazip.com` (v2);
* anchors byte-verified in the source corpora and cross-checked against 12
  FP families (redline, mars, azorult, pony, lunar, knight, itroublvetsc,
  phantom, raven, sircookie, zerotrace, octalyn) with the results folded
  into §4;
* binary-level corroboration of the lineage markers via the Phantom fork's
  compiled `Stub/stub.exe`.

## 8. Limitations & known gaps

1. **No compiled Stealerium binary in the corpus** — binary-form anchors are
   inferred from source strings; the only compiled corroboration is the
   Phantom fork's stub.exe (a fork, not a first-party build). Confidence
   MEDIUM (both anchors.json files) for exactly this reason.
2. **No w3 family-exclusive binary anchor** — the analysis could not find a
   weight-3 anchor that is both family-exclusive and present in compiled
   output (`--- Webhook ---` appears only in unbuilt stubs); hence the
   shipped rules are combined weight-2/medium with 2-of-N conditions, which
   will also score Phantom builds (documented cross-family fire, §4).
3. **Shared-lineage ceiling**: a rebrand that strips the `Stealerium`
   namespace (and v2's builder resource names) while keeping the crypto
   constants is indistinguishable from Phantom/Zalupa-class forks — the
   extractor's metadata gate would then classify it as the respective fork
   family, which is the intended lineage behavior.
4. **v1 DEBUG default webhook undecryptable** under the kit's own key
   (foreign/older key) — its plaintext is unknown.
5. **v2 dead-code arrays** (7/26-byte "encrypted" blobs) cannot decrypt under
   AES-CBC; their plaintexts are only known from trailing source comments.
6. The extractor's `findKeyMaterial` salt handling: when the sample's
   35-byte password run is found, the salt still falls back to the kit
   constant (works for all known lineage builds but assumes salt stability).
