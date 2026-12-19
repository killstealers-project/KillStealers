# Skuld Stealer — family reference

Skuld is an open-source **Go credential stealer** by `hackirby` (repo
`hackirby/skuld`, MIT, "PoC. For Educational Purposes only") with **no
builder**: the operator edits a `CONFIG` map literal in `main.go`
(Discord webhook + 11 clipper addresses) and rebuilds with
`go build -ldflags "-s -w"`. It is a fat modular stealer — fodhelper UAC
bypass, 37 Chromium + 10 Gecko browsers, Discord token theft *plus live
login/2FA/credit-card injection*, remote-fetched wallet-injection payloads
(atomic.asar / exodus.asar staged from GitHub), an 11-coin clipper, games,
anti-VM/anti-debug/anti-Defender, self-hide and persistence — exfiltrating via
Discord webhook and GoFile. The corpus is **source-only** (no shipped PE); the
extractor recovers the webhook and clipper set as plaintext `.rodata` literals
(validated on synthetic builds), the wide `Global\…` mutex GUID, and the
kit's module inventory from pclntab.

## 1. Family overview

* **Lineage**: open-source Go project (`hackirby/skuld`, MIT license,
  "PoC. For Educational Purposes only"). README banners color `0xb143e3`
  reused as the Discord embed color in code. Widely forked (badge in README),
  so re-branded builds in the wild are likely.
* **Versions covered**: one snapshot (`skuld-main`, the Ultimate-Stealer-
  Collection source zip); no version string beyond the repo state.
* **Language/runtime**: **Go, Windows-only** (`golang.org/x/sys`, syscall).
  Build flags per README: `-ldflags "-s -w"`, optional `-H=windowsgui`,
  optional UPX (~10 MB → ~3 MB). **No string obfuscation, no garble by
  default** — every literal is plaintext in the shipped PE.
* **Builder**: none — the "build" step is editing `main.go`'s `CONFIG` map
  (README "Usage": "Open main.go and edit config with your Discord webhook and
  your crypto addresses"). No panel.
* **Components inventory** (corpus `work/x/source-codes/skuld-zip`,
  `skuld-main/` — 55 files; source only, no PE/build artifacts):

| component | path | size | sha256 (16-hex prefix) |
|---|---|---|---|
| entry + CONFIG map | `main.go` | 1 982 | `3556c4eef568…` |
| webhook sender (skuld persona consts) | `utils/requests/requests.go` | 3 846 | `44c58d5f0f90…` |
| single-instance mutex GUID | `utils/program/program.go` | 990 | `61674cd2a160…` |
| UAC bypass (fodhelper) | `modules/uacbypass/bypass.go` | 1 639 | `bf7a4504a6a5…` |
| browser decrypt (DPAPI, AES-GCM v10/v11, Gecko PBE + AES-128-CBC) | `modules/browsers/*.go` | ~17 KB | — |
| Discord token / backup-code theft | `modules/tokens/tokens.go`, `modules/discodes/discodes.go` | 12 709 / 1 244 | — |
| Discord injection | `modules/discordinjection/injection.go` | 3 819 | `8417dc680e60…` |
| wallet injection | `modules/walletsinjection/walletsinjection.go` | 2 042 | `b52330fbc72a…` |
| clipper | `modules/clipper/clipper.go` | 1 272 | `b0c66ae34887…` |
| antiVM / antivirus / antidebug | `modules/antivm/antivm.go` etc. | 23 342 / 3 211 / 4 097 | — |
| all 19 modules + utils | `modules/**`, `utils/**` | 55 files | — |

* **Capability set**: multi-user session theft ("every user on every disk"),
  37 Chromium + 10 Gecko browsers, Discord tokens + backup codes +
  **injection** (login/2FA/credit-card/QR-block), wallet injection
  (remote `.asar` payloads), clipper (11 coins: BTC, BCH, ETH, XMR, LTC, XCH,
  XLM, TRX, ADA, DASH, DOGE), 10 local wallets + 55 extensions, 14 game
  launchers, anti-debug/anti-VM/anti-Defender, fake-error decoy, startup
  persistence, self-hide (`attrib +h +s`), system info via
  `https://api.ipify.org`, GoFile exfil.

## 2. Kit provenance

Ultimate-Stealer-Collection kit entry: `work/x/source-codes/skuld-zip`
(`skuld-main`) — **source tree only; no compiled binary ships**. Provenance is
the public GitHub repo `hackirby/skuld` (MIT; README in corpus lists all 19
modules). Supporting author infrastructure named in the code:
`hackirby/discord-injection` and `hackirby/wallets-injection` repositories —
the injection payloads are **fetched from these repos at runtime**, i.e. the
author's GitHub is an active staging/dependency server for every build.
README credits acknowledge the usual stealer ecosystem (browsers/wallets
lists). No authored YARA/writeup/extractor shipped — anchors and the extractor
were re-derived by fresh static analysis of the source tree (all anchor
strings byte-verified via `rg` + `_w4b/anchorcheck.py`).

## 3. Technical analysis

### Config storage — exact

`main.go:25-40`, a Go composite literal compiled into the binary:

```go
CONFIG := map[string]interface{}{
    "webhook": "",
    "cryptos": map[string]string{ "BTC": "", "BCH": "", "ETH": "", "XMR": "", "LTC": "",
                                    "XCH": "", "XLM": "", "TRX": "", "ADA": "", "DASH": "", "DOGE": "" },
}
```

Operator fills values and rebuilds. In the shipped PE the filled webhook
string and the 11 clipper addresses are **plaintext Go string literals in
`.rodata`** (Go string data, no NUL termination), with the map keys
("webhook"/"cryptos"/tickers) compiled into adjacent rodata blobs. Hard-coded
behavioral constants (never operator config): the three injection URLs
(`main.go:61,65,66`) and the webhook persona in
`utils/requests/requests.go:174-183` — `username:"skuld"`,
`avatar_url:"https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg"`, footer
`"skuld - made by hackirby"`, footer icon
`https://avatars.githubusercontent.com/u/145487845?v=4` (hackirby's GitHub
avatar, UID 145487845), embed color `0xb143e3`.

### Crypto

| purpose | algorithm | key material | evidence |
|---|---|---|---|
| config storage | **none** — plaintext literals | n/a | main.go:25-40 |
| Chromium passwords/cookies | DPAPI (`CryptUnprotectData`) on master key → **AES-256-GCM** (v10/v11 prefixes) | per-victim master key from `Local State` | `modules/browsers/masterkey.go:37`, `decrypt.go:18-42` |
| Gecko logins | key3/key4 PBE → **AES-128-CBC** `finallyKey[:24]` | per-profile | `modules/browsers/crypto.go:142,186`, `masterkey.go:90` |
| Discord tokens | DPAPI on `Local State` + token file | per-victim | `modules/tokens/tokens.go:27-30` |

**No kit-embedded keys/constants** — all victim-side. No decrypt test is
possible on kit material (config vector is a plaintext string scan); browser
crypto was verified by line-level reading and matches industry-standard
algorithms.

### Notable behaviors

* **UAC bypass via fodhelper** (ms-settings registry hijack,
  `modules/uacbypass/bypass.go:38-62`).
* **Discord injection**: the runtime-fetched
  `raw.githubusercontent.com/hackirby/discord-injection/main/injection.js`
  blocks QR login and injects credential/2FA/credit-card collection into the
  Discord client flow.
* **Wallet injection**: remote `.asar` replacement payloads for Atomic and
  Exodus, fetched at runtime from `hackirby/wallets-injection`.
* Multi-user harvesting across disks, fake-error decoy, self-hide
  (`attrib +h +s`), startup persistence, anti-debug/anti-VM/anti-Defender.
* **Single-instance mutex**: `Global\3575651c-bb47-448e-a514-22865732bbc`
  (CreateMutexW) — note the **malformed GUID** (last group only 3 chars),
  which makes it rarer/collision-free.

## 4. YARA suite — `rules/skuld_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Confidence | Condition |
|---|---|---|---|
| `Skuld_Suite` | 3 | high | 1 of 5 family-exclusive anchors (ASCII or wide) |
| `Skuld_Suite_Support` | 1 | low | 2 of 3 corroborators |

Anchor table (anchors.json; all byte-verified in the source, 0 hits in the 7
sibling families of the wave):

| anchor | context | weight |
|---|---|---|
| `skuld - made by hackirby` | Discord webhook embed footer (`requests.go:180`) — self-identification | 3 |
| `https://raw.githubusercontent.com/hackirby/discord-injection/main/injection.js` | runtime-fetched Discord injection payload (`main.go:61`) — attacker-staged dependency | 3 |
| `https://github.com/hackirby/wallets-injection/raw/main/atomic.asar` | Atomic wallet injection payload (`main.go:65`) | 3 |
| `https://github.com/hackirby/wallets-injection/raw/main/exodus.asar` | Exodus wallet injection payload (`main.go:66`) | 3 |
| `3575651c-bb47-448e-a514-22865732bbc` *(wide)* | `Global\…` CreateMutex single-instance GUID (`program.go:60`) — malformed last group, collision-free | 3 |
| `https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg` | webhook `avatar_url` (`requests.go:175`) | 2 |
| `https://avatars.githubusercontent.com/u/145487845?v=4` | embed footer icon = hackirby's GitHub avatar (`requests.go:181`) | 2 |
| `https://api.ipify.org` | IP lookup (`requests.go:39`) — **GENERIC**, shared by many stealers | 1 — supporting only |

**Lineage notes.** `work/demotion_log.json` has **no skuld entry** — no
anchor was demoted by the cross-family FP matrix. The generic
`https://api.ipify.org` was flagged non-family-exclusive *by the analysis
itself* and is quarantined in `Skuld_Suite_Support` (never identifies alone;
the suite header records the cross-family note). FP matrix
(`work/fp_matrix.json`): **zero fires of either skuld rule** — expected, since
the corpus is source-only and both rules are PE-guarded; the incoming
cross-family fires on *our* corpus are shared wallet-list markers:
`OxilStealer_Suite_Support` + `META_WALLET_EXTENSION_HUNT` on
`modules/tokens/tokens.go`, `REDLINE_WALLET_PARSER_CONFIG` on
`modules/wallets/wallets.go`, `OxilStealer_Suite_Support` on
`utils/requests/requests.go` — all generic wallet-extension/RedLine-list
heuristics tripping on the common ecosystem file lists, not skuld FPs.
Rebrand detection rationale (analysis §8): forks that strip the "hackirby"
branding usually keep the mutex GUID or the raw.githubusercontent injection
URL — hence their weight-3 status.

## 5. Extractor — `toolsrc/skuldextractor` (binary: `extractors/Skuld`)

```
Usage:   extractors/Skuld <sample-path>
Output:  [Skuld] progress lines on stdout
         Skuld_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false); 1 = operational failure
```

Go, stdlib + `toolsrc/grabberkit`. Static parse only — never executed, no
network, no writes outside the CWD JSON artifact. PE inputs → binary leg;
text inputs → source leg.

**Identification gate**: score ≥ 3 **and** at least one weight-3
family-exclusive anchor (footer string, any hackirby injection/wallet URL, the
mutex GUID in ASCII *or* wide form). `api.ipify.org` is weight 1 and never
identifies. A `UPX!`-marked sample with no readable anchors is reported as
"UPX-packed, unpack first (upxunpacker)".

**Binary leg** (`built_sample`) — what it extracts:

* `webhook` — regex
  `^https://discord\.com/api/webhooks/\d+/[\w-]+$` (older `discordapp.com`
  forms accepted) over the string blob; hits become IOCs.
* **Clipper set** — ticker-proximity pairing: for each of the 11 tickers, the
  nearest coin-address-shaped literal within 256 bytes (Go map literals keep
  keys/values in one contiguous rodata blob; addresses run contiguously after
  the ticker, no word boundaries), plus a split-string adjacency fallback
  (distance ≤ 2 in the string list). Per-coin shapes: base58 for
  BTC/DOGE/BCH/LTC/DASH, `0x…{40}` hex for ETH/ADA, Monero `4…{94}`, TRX
  `T…{33}`, XLM `G…{55}`, XCH bech32 `xch1…{58}`; the all-zeros
  `0x0000…` placeholder is excluded.
* `mutex` — wide `Global\3575651c-…` form (ASCII fallback).
* `modules` — module inventory from **pclntab import paths**
  (survives `-s -w`): `hackirby/skuld` module paths.
* Kit IOC constants (injection URLs, avatars, ipify, gofile endpoints) as
  named fields + IOCs. Config note distinguishes a built sample with a
  webhook literal vs. an unbuilt template (CONFIG values compile to empty
  strings — anchors/modules still recovered).

**Source leg** — variants:

* `stub_source` / `stub_source_unbuilt` — `main.go` with the `CONFIG :=`
  literal: parses `webhook` and all 11 `cryptos` ticker→address pairs
  directly; an all-empty CONFIG flips the variant to `stub_source_unbuilt`
  (operator fills and rebuilds per README).
* `kit_source` — any other kit source (e.g. `requests.go` persona) with
  kit IOC constants; mutex const reported.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, variant, components[{type,detail}], config{fields{},
modules[]}, config_notes, crypto, iocs{discord_webhooks, gates, other,
btc/eth_wallets, …}, notes`. Variants ∈ {`built_sample`, `stub_source`,
`stub_source_unbuilt`, `kit_source`}.

## 6. IOCs

**None live** — the kit ships the `CONFIG` template with an empty webhook
(`""`). Design-time network contacts (table with sources):

| kind | value | source |
|---|---|---|
| injection payload | `https://raw.githubusercontent.com/hackirby/discord-injection/main/injection.js` — **actively downloaded at runtime** (live kill-switch/exfil dependency) | main.go:61 |
| injection payload | `https://github.com/hackirby/wallets-injection/raw/main/atomic.asar` | main.go:65 |
| injection payload | `https://github.com/hackirby/wallets-injection/raw/main/exodus.asar` | main.go:66 |
| exfil infra | `https://api.gofile.io/getServer` + `https://%s.gofile.io/uploadFile` | requests.go |
| geo | `https://api.ipify.org` | requests.go:39 |
| persona | `https://i.ibb.co/GFZ2tHJ/shakabaiano-1674282487.jpg` (webhook avatar) | requests.go:175 |
| attribution | `https://avatars.githubusercontent.com/u/145487845?v=4` (hackirby's GitHub avatar — soft attribution IOC) | requests.go:181 |
| mutex | `Global\3575651c-bb47-448e-a514-22865732bbc` | program.go:60 |
| config-supplied | operator webhook + 11 clipper addresses (do not block-list blanks) | main.go CONFIG |

## 7. Validation record

From `work/validations/skuld.json` (new extractor, `go build` + `go vet`
clean):

* **Target**: `work/x/source-codes/skuld-zip/skuld-main/main.go` —
  **exit 0, identified: true** as `stub_source_unbuilt` via the weight-3
  injection URLs (score 9): full CONFIG map parsed (webhook + all 11 cryptos
  tickers, empty per the shipped template) + 3 injection-URL IOCs.
* Real kit sources from the record: `requests.go` → `kit_source` via
  `skuld - made by hackirby` + both avatar URLs (score 8); `program.go` →
  `kit_source` via the malformed mutex GUID (score 3).
* **Binary vector validated on synthetic fixtures `work/fix/skuld/`**: built
  fixture → `built_sample` (score 20) with webhook + **all 11 clipper
  addresses** recovered via ticker-proximity per-coin regexes, wide
  `Global\` mutex, kit constants and hackirby/skuld module paths; unbuilt
  fixture → identified without config values (documented empty-string
  compile-out of the CONFIG template).
* **Negative controls**: shadowsniff TG fixture, ork `ORK.exe`, necro fixture
  PE — all exit 0, `identified:false`.
* Config vector is plaintext Go rodata per the analysis — **no decrypt test
  applicable** (no kit crypto exists).

## 8. Limitations & known gaps

1. **No shipped binary in the corpus** — the plaintext-string extraction
   vector (Go map-literal rodata adjacency for the clipper set) is
   fixture-validated, not verified against a real `go build` output; the
   webhook scan is trivial and certain. Confidence MEDIUM for that reason
   only (anchors.json).
2. **UPX-packed variants**: rules/extractor need the sample unpacked first
   (`toolsrc/upxunpacker`); a UPX sample with no readable anchors is
   reported as such rather than misidentified.
3. **garble-built forks**: anchors #2–#4 (GitHub URLs) survive garble only
   partially (garble hashes strings); detection of such rebuilds would have
   to rely on the wide mutex GUID + behavioral match instead.
4. **Runtime dependency liveness**: whether the `hackirby/discord-injection`
   and `hackirby/wallets-injection` repos remain live was not verified (no
   network calls performed in analysis).
5. No builder/panel exists — nothing else to recover; the only config surface
   is the single `CONFIG` literal.
