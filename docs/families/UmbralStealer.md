# UmbralStealer — family reference

Umbral Stealer v1.3 is a free open-source C# .NET Discord-webhook stealer by
**Blank-c** (GitHub `Blank-c/Umbral-Stealer`, the same author as
Blank-Grabber, which the README explicitly advertises). The kit is a WinForms
(Bunifu UI) builder plus a console .NET x86 payload template
(`Umbral.payload`); the builder opens the template with **Mono.Cecil** and
patches the `Settings` static-constructor `ldstr` operands in order —
base64 key, base64 IV, then three **AES-256-GCM** blobs (webhook, version
`v1.3`, 20-char mutex) and 14 boolean `Ldc_I4` flags — and finishes every
built payload with **Quasar's Renamer** (identifier overload-renaming to
20-char random strings), destroying identifier anchors while string
constants survive. The crypto chain was decrypt-verified end-to-end on real
bytes (a Raxid rebrand of the payload): version and mutex recovered with GCM
tag verification. Lineage: **Penumbra** and **Rahid/Raxid** stealers are
Umbral forks; legion-stealer's renamer also credits Umbral.

## 1. Family overview

* **Lineage**: open-source by Blank-c. Derived kits in the same corpus:
  **Penumbra Stealer** (`docs/families/Penumbra.md`), **Rahid/Raxid
  Stealer** (`docs/families/RahidStealer.md`), and legion-stealer's renamer
  credit. The `.ligma` marker is lineage-level.
* **Versions covered**: v1.3 (the corpus snapshot).
* **Language/runtime**: C# .NET Framework 4.x — builder = WinForms (Bunifu
  UI), payload = console .NET x86 (`Umbral.payload`).
* **Packer**: none — but the builder applies **Quasar's Renamer**
  (`github.com/quasar/Quasar/blob/master/Quasar.Server/Build/Renamer.cs`
  credit in source) to every built payload: shipped builds lose all
  identifier anchors but keep string constants.
* **Actor hints**: copyright "Copyright © Blank-c"; version string `v1.3`.
* **Components inventory** (corpus `work/x/umbral-stealer/umbral-stealer-7z/`
  + `work/x/source-codes/umbral-stealer-src-zip/`):

| role | path | size | sha256 |
|---|---|---|---|
| builder (binaries corpus) | `Umbral.Stealer/Umbral.builder.exe` | 116 736 | `bb19b002df31e1196b4e6530cf54c449e9cf1383d3adc5334a0442fa96b36344` |
| builder PDB (debug info!) | `…/Umbral.builder.pdb` | 116 224 | — |
| payload template | `…/Umbral.payload` | 235 520 | `23d651ed623affcb1b71457c07c4f887a6ac44b04ceef74850292ab38d1b3287` |
| full source | `source-codes/umbral-stealer-src-zip/Umbral-Stealer-main/` (payload+builder) | — | — |
| deps | jose-jwt.dll (AesGcm impl), Vestris.ResourceLib, Mono.Cecil*, Bunifu.* | — | `a02b713b…` / `7da3f0e7…` / `71c8b012…` |

The template ships with **empty** config strings; the 116 KB builder
patches it via Mono.Cecil (plus VERSIONINFO — CompanyName,
FileDescription, ProductName, LegalCopyright, LegalTrademarks, InternalName,
OriginalFilename — and icon).

## 2. Kit provenance

Ultimate-Stealer-Collection kit entries: the binaries corpus (builder + PDB +
payload template + dependencies) **and** the full source tree. Provenance
evidence: the embedded credit `https://github.com/Blank-c/Umbral-Stealer`
(payload `#US` + builder exe + sources), copyright "Copyright © Blank-c",
and the Quasar Renamer credit line (provenance of the build obfuscation
step). The README (source corpus) advertises Blank-Grabber as the same
author's product. `Umbral.builder.pdb` carries debug paths — noted but not
fully mined for actor hints (§8). Nothing kit-authored (YARA/extractor)
shipped — all deliverables re-derived by fresh static analysis, with the
crypto chain decrypt-verified on real bytes.

## 3. Technical analysis

### Config storage — exact (source-verified, byte-proven)

`Umbral.payload.Settings` **static constructor (.cctor) Ldstr operands**
(in the `#US` heap). The builder (`Builder.cs`) opens the template with
Mono.Cecil, finds `Umbral.payload.Settings..cctor`, and patches **in
order**:

* Ldstr #1 = `base64(32-byte AES key)` — random per build
* Ldstr #2 = `base64(12-byte AES nonce/iv)` — random per build
* Ldstr #3 = `base64(AES-256-GCM(Webhook))` = `base64(ciphertext‖tag16)`
* Ldstr #4 = `base64(AES-256-GCM(Version))` — builder constant `v1.3`
* Ldstr #5 = `base64(AES-256-GCM(Mutex))` — random 20-char alphanumerics
* 14 booleans in order: `ping, startup, antiVm, melt, blockAvSites,
  stealDiscordToken, stealPasswords, stealCookies, stealGames,
  stealTelegramSessions, stealSystemInfo, stealWallets,
  takeWebcamSnapshot, takeScreenshot` — patched as `Ldc_I4` 0/1 in the
  same cctor.

### Crypto (fully verified with a decrypt-run on real bytes)

* **Algorithm**: AES-256-GCM (jose-jwt's `AesGcm`/BCrypt P/Invoke wrapper
  in the payload; the builder encrypts with the same). Key = 32 random
  ASCII alphanumerics, IV = 12 random ASCII alphanumerics — both stored as
  base64 Ldstrs; ciphertext layout = `base64(ciphertext ‖ 16-byte tag)`,
  no AAD.
* **Decrypt-run** (real bytes of `rahid-stealer-7z/og.exe`, a Raxid-rebrand
  of `Umbral.payload` whose `#US` carries the 5 config Ldstrs):
  key Ldstr `aERWeDd5NGgyNmN1OG1MaE9wa1VFeEFaQVlISG1PMzc=` →
  `hDVx7y4h26cu8mLhOpkUExAZAYHHmO37`; iv Ldstr `aERWeDd5NGgyNmN1` →
  `hDVx7y4h26cu`; `uidMnSMtVdqVGdKza/DX8OZXm7g=` → **`v1.3`**;
  `p10knC6o9dy3zNXs6lrvvKOFtlK//K8iZImU56wrHpYGAb8L` →
  **`kKF2NkSUBcfDtEavvyw1`** (the 20-char mutex). Both decryptions passed
  GCM tag verification (`Crypto.Cipher.AES decrypt_and_verify`),
  proving the chain end-to-end. (The webhook slot in that variant was
  replaced by Raxid's Telegram C2 — see the Rahid report.)

## 4. YARA suite — `rules/umbralstealer_suite.yar`

Two rules, both PE-guarded:

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `UmbralStealer_Suite` | 3 | high | banner *(wide)* ∨ GitHub credit ∨ Opera UA |
| `UmbralStealer_Suite_Support` | 1 | low | 2 of 3 lineage/builder markers |

Anchor table (anchors.json):

| anchor | context | weight |
|---|---|---|
| `==================Umbral Stealer==================` *(wide + ascii)* | report banner in the template's `#US` (SaveData.cs) | 3 — survives renaming |
| `https://github.com/Blank-c/Umbral-Stealer` | embedded credit URL in payload `#US` + builder | 3 |
| `Opera/9.80 (Windows NT 6.1; YB/4.0.0) Presto/2.12.388 Version/12.17` | HTTP UA used by Sender/TokenStealer — whole-corpus unique | 3 — survives renaming |
| `Umbral.payload` *(#Strings UTF-8)* | template namespace — shared with rahid `og.exe`/`og2.exe`; **destroyed by Renamer in builds** | 2 — lineage marker |
| `Umbral.builder` | builder assembly name | 2 |
| `.ligma` | temp archive extension `{random15}.ligma` | 1 — lineage marker (also Penumbra + Raxid) |

**Lineage notes.** `work/demotion_log.json` has **no umbral entry** — no
anchor was demoted post hoc; the analysis instead pre-lowered the
fork-shared markers (`Umbral.payload`, `.ligma`) into the Support rule (the
suite header lists them as not family-exclusive; they also fire for
Penumbra/Rahid/Raxid builds, tagging "Umbral lineage"). FP matrix
(`work/fp_matrix.json`): `UmbralStealer_Suite` fires on exactly one file —
the family's own `Umbral.payload` template — with **zero outgoing
cross-family fires and zero incoming fires** on the binaries corpus (only
`REDLINE_WALLET_PARSER_CONFIG` on the source tree's
`WalletStealer.cs`, a generic wallet-list heuristic). Built samples are
Renamer-obfuscated, so identifier anchors are unavailable there — the three
w3 anchors are all *string* constants that survive renaming.

## 5. Extractor — `toolsrc/umbralstealerextractor` (binary: `extractors/Umbral`)

```
Usage:   extractors/Umbral <sample-path>
Output:  [Umbral] progress lines on stdout
         Umbral_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit` (CLI metadata walker + AES-GCM). Static
parse only — never executed, no network, no writes outside the CWD JSON
artifact.

**Identification gate**: the three w3 string anchors only — wide banner,
GitHub credit URL (ascii or wide), Opera UA. `.ligma` / `Umbral.payload`
are lineage-level and never identify alone (reported as components).

* **Builder leg** (variant `builder`): `#Strings` contains
  `Umbral.builder` → the WinForms/Bunifu builder component described
  (Mono.Cecil cctor patching + VERSIONINFO + icon + Quasar Renamer on
  output).
* **Payload legs**:
  * `built_sample` — `#US` heap dual-walk → base64 Ldstrs;
    **order-tolerant key/iv discovery** (`findKeyIV`: a base64 Ldstr
    decoding to exactly 32 bytes followed by one decoding to 12 bytes —
    forks may shift Ldstr order); every other blob is split
    `ct‖tag16` and AES-256-GCM-decrypted, with GCM tag verification;
    plaintexts classified by shape: Discord webhook (→ IOC), `v\d+\.\d+`
    version, 20-char alphanum mutex, other URLs (→ IOC); mismatches
    recorded with "gcm tag mismatch under recovered key" notes.
    `encrypted_values[{field, base64, plaintext, ok, note}]` in the
    config; crypto block reports key/iv hex + the per-build randomization.
  * `unbuilt_template` — no key/iv pair in the heap: empty
    webhook/version/mutex slots with the "builder patches at build time"
    note + stub component.
* Family IOC endpoints from the `#US` heap: `ip-api.com/json/?fields=225545`,
  `gstatic.com/generate_204`, the three Discord API endpoints.
* The 14 build booleans live as `Ldc_I4` constants in the same method —
  IL-level, **not statically extracted** (documented note in the output).

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[], config{fields{}, encrypted_values[]},
config_notes, crypto[{scheme, key_hex, iv_hex, notes}],
iocs{gates, discord_webhooks, other}, notes`. Variants ∈ {`builder`,
`built_sample`, `unbuilt_template`}.

## 6. IOCs

| kind | value | source |
|---|---|---|
| infra | `https://github.com/Blank-c/Umbral-Stealer` | payload/builder |
| ip-lookup | `http://ip-api.com/json/?fields=225545` | payload |
| connectivity | `https://gstatic.com/generate_204` | payload |
| api | `https://discord.com/api/v10/users/@me`, `…/outbound-promotions/codes` (token validation + nitro promo-code claim) | payload |
| api | `https://discordapp.com/api/v9/users/@me/billing/payment-sources` | payload |
| tool | AV-site blocklist (virustotal.com … clamav.net etc., 30 hosts) | payload `#US` |
| config-supplied | webhook + mutex per build; no live webhook in corpus (template ships empty; the og.exe variant uses TG C2 instead) | builder input |

## 7. Validation record

From `work/validations/umbral-stealer.json`:

* **Target**: the real corpus template
  `…/umbral-stealer-7z/Umbral.Stealer/Umbral.payload` — **exit 0,
  identified: true** as `unbuilt_template` (banner + Blank-c GitHub credit +
  Opera UA w3 anchors; empty Settings cctor slots; the infra IOC set
  recovered); `Umbral.builder.exe` identified as `builder`.
* **AES-256-GCM chain validated twice**:
  1. **synthetic built-sample fixture** (`work/fix/umbral-stealer/`, fresh
     32/12-char key+iv Ldstrs + GCM ct‖tag blobs) → webhook / version
     `v1.3` / mutex all decrypted **with tag verification**;
  2. **real Umbral-derived bytes** — `rahid og.exe` (the analysis's
     decrypt-run target, UA w3 anchor intact) → version `v1.3` + mutex
     `kKF2NkSUBcfDtEavvyw1` recovered, matching the analysis exactly.
* **Negative tests**: `SirTrust.exe`, `Stealerv37.exe` — identified:false,
  exit 0. `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **The 14 build booleans are not statically extracted** — they are
   `Ldc_I4` constants in the same cctor; extraction was verified only
   against source, not against a built sample's cctor bytes (the og.exe
   variant's cctor was not byte-dumped for the bools).
2. **Renamer blindness on identifiers**: every built payload has its
   identifiers overload-renamed (Quasar Renamer), so anything keyed on
   `Umbral.payload` namespace names fails on builds — detection and
   extraction both rely on the surviving string constants (banner/credit/
   UA) and the b64 Ldstr patterns.
3. **Fork drift**: Penumbra/Legion/Rahid forks may shift the Ldstr order
   or add fields — the extractor is order-tolerant (32B/12B pair matching)
   but exotic layouts are untested.
4. **`Umbral.builder.pdb` debug paths not fully mined** for actor hints.
5. No live webhook in the corpus (template empty; the only real derived
   build — og.exe — replaced the webhook slot with a Telegram C2).
