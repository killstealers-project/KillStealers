# KudetaTokenGrabber — family reference

KudetaTokenGrabber is the lineage view of the single "K.T.G | Kudeta Token
Grabber" builder kit (see `docs/families/Kudeta.md` for the kit/steal-scope
view): a 2022-era WinForms/MetroFramework **builder wrapped around the
public NightfallGT "Simple Discord Token Grabber" source** — the stub
template embedded in the builder's `stringSource` resource carries the
footer `made by NightfallGT | github.com/NightfallGT`. The builder compiles
a fresh C# console stub at build time via CodeDom (`CompileAssemblyFromSource`
with `/win32icon`); the operator webhook is injected as the plaintext
placeholder `%INSERT_WEBHOOK%`, optional startup/fake-error code as
`%CODE_BLOCK_1/2%`, and the built stub's webhook lands as a plain string
literal in its `#US` heap. Steal scope is Discord tokens only (leveldb
scan) + account info via the Discord API + victim IP. **No crypto exists
anywhere in the family.** The builder binary itself has a malformed PE
header (`NumberOfRvaAndSizes = 0`), so tooling must locate the CLR `BSJB`
blob by scan rather than through the data directories — a quirk this
family's analysis specifically verified.

## 1. Family overview

* **Lineage:** NightfallGT "Simple Discord Token Grabber" (footer literal
  in the stub source). Kudeta is a **builder wrapped around that public
  source**, not an original stealer core.
* **Version/role:** token-grabber **builder** (GUI), ~2022 (sample
  timestamps Apr 2022; the shipped MetroFramework DLLs are 2016-era).
* **Language/stack:** C#/.NET Framework 4.x (WinForms, MetroFramework UI;
  CLR v4.0.30319). Build output = fresh CodeDom-compiled console-subsystem
  exe (source embedded, compiled at build time with `csc` + `/win32icon`).
* **Packer:** none. PE32 (i386, machine 0x14c), 3 sections
  (`.text` 0x200/0xD600, `.rsrc`, `.reloc`), no overlay, no TLS tricks.
* **Actor hints:** `K.T.G | Kudeta Token Grabber` window title; UI tab
  "About The Kudeta".
* **Components inventory** — **exactly one real family binary** in the
  corpus:

| file | role | size | sha256 |
|---|---|---|---|
| `kudeta-token-grabber-7z/Kudeta Token Grabber.exe` | builder (the only real family binary) | 73 216 | `fc7e82dc214188831efae46d0dc01e453a40a46d31a77aa7354c28bd7be1f286` |
| `MetroFramework.dll` / `.Fonts.dll` / `.Design.dll` | UI libs (3rd-party, 2016, not malware) | 353 280 / 672 256 / 16 896 | `c2c12d31…`, `c843869a…`, `0a4a9608…` |

* **No shipped stub, no panel in the corpus** — only the builder + its
  embedded stub source. PE details (hand-parsed): `NumberOfRvaAndSizes =
  0` in the optional header (malformed — `file(1)` still IDs Mono/.NET
  because the CLR metadata blob `BSJB` at 0x22CC is present); streams:
  `#~` @0x2338 (0xa9c), `#Strings` @0x2dd4 (0x1020), `#US` @0x3df4
  (0x90c), `#GUID` @0x4700, `#Blob` @0x4710 (0x464).

## 2. Kit provenance

Ultimate-Stealer-Collection batch, path
`x/kudeta-token-grabber/kudeta-token-grabber-7z/`. The kit's lineage is
public-source: `github.com/NightfallGT` (Simple-Discord-Token-Grabber) —
the builder wraps that source with a Metro UI and a compile-at-build-time
chain. Kit-authored credits: the About tab + EULA strings name "The
Kudeta" (managed resource entry 1). This report (W3-b) was verified and
corrected byte-level by W4-c (see §4 for the one material correction:
`%INSERT_WEBHOOK%` is shared NightfallGT-lineage, not family-unique).
Nothing else — no sale threads/channels/prices — survives in the binaries,
so none is claimed.

## 3. Technical analysis

### Config storage — exact

* **In the builder:** no stored config. Webhook / fake-error / startup /
  icon / exe-name are runtime UI inputs (MetroForm text boxes — UI string
  evidence in `_w3b/kudeta_us.txt`: `Webhook:`, `Test`, `Add to Startup`,
  `Fake Error`, `Edit Icon`, `Exe Name`, `Build`); nothing is persisted in
  the builder binary.
* **In BUILT stubs (what the extractor targets):** the stub is compiled
  *from the embedded source* by `Microsoft.CSharp` CodeDom
  (`CompileAssemblyFromSource`). The webhook becomes a plain **string
  literal in the stub's `#US` metadata heap**
  (`Webhook wh = new Webhook("%INSERT_WEBHOOK%")` → literal URL). The
  fake-error block and startup call are spliced in as raw C# text
  (`%CODE_BLOCK_1%`, `%CODE_BLOCK_2%`), so they appear as compiled IL, not
  data.
* **Embedded stub source location (byte-exact):** managed resource
  `GrabberBuilder.Properties.Resources.resources` (BEEFCACE blob at file
  offset **0x91D0**), entry name `stringSource` (UTF-16LE, 7-bit len
  0x18), value = string, typecode int32 `01 00 00 00` + 7-bit length
  `AF 43` = 0x2F | 0x43<<7 = **8 623 bytes of ASCII source starting at
  file offset 0x92AC** — extracted verbatim to
  `_w3b/kudeta_stub_source.cs` (241 lines).

### Crypto

**None.** No encryption, no encoding, no key material anywhere in builder
or stub source (verified: no `RijndaelManaged`/`Aes`/`Rfc2898`/`Xor` in
`#Strings`, `#US`, or the stub source; the webhook is used as a plaintext
URL). The only "obfuscation" is that the payload is *source code compiled
at build time*.

### Extractor design (for built stubs)

```
1. Parse PE, locate CLR metadata (BSJB) even if NumberOfRvaAndSizes=0
   (the kudeta-builder malformed-header trick does not apply to stubs,
   but the extractor scans anyway).
2. Parse stream headers; take the #US heap.
3. Decode #US entries (compressed-uint length + UTF-16LE).
4. Config = first US string matching
     ^https://(discord|discordapp)\.com/api/webhooks/[\w/]+
   → webhook. Optional blocks: detect startup by presence of
   "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" + value name
   "Discord Token Grabber"; fake-error from the MessageBox literal pair.
5. IOC harvest = same webhook URL; exfil schema fixed (SendToken JSON embed).
```

Verified on the builder binary: `%INSERT_WEBHOOK%`, `%CODE_BLOCK_1%`,
`%CODE_BLOCK_2%`, `Compiling Tokengrabber..`, `/win32icon:` all present in
the builder `#US` heap (offsets 0x3df4+). No shipped stub exists to run
step 4 on, so the vector is **source-proven, not byte-proven** (§8).

## 4. YARA suite — `rules/kudetatokengrabber_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family =
"Kudeta Token Grabber"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `KudetaTokenGrabber_Suite` | 3 (high conf.) | ascii `GrabberBuilderCODE` (stub namespace — survives into every built stub's `#Strings`) OR `K.T.G \| Kudeta Token Grabber` (builder Form title) | MZ and 1-of-2 |
| `KudetaTokenGrabber_Suite_Support` | 1 (low conf.) | 2-of-5: `%INSERT_WEBHOOK%`, `%CODE_BLOCK_1%`, `GrabberBuilder.Resources.stringSource.txt` (resource name), NightfallGT footer, `ip4.seeip.org` | MZ and 2-of-5 |

Anchor table (W3-b report + W4-c byte-level re-verification on
`fc7e82dc…f286`; offsets are file offsets in the builder):

| anchor | found at (kind) | weight | placement |
|---|---|---|---|
| `GrabberBuilderCODE` | ascii @0x9405 (embedded stub source resource) | 3 | Suite — corpus-wide unique (0 hits) |
| `K.T.G \| Kudeta Token Grabber` | UTF-16 @0x4654 (`#US`) | 3 | Suite — corpus-wide unique |
| `%INSERT_WEBHOOK%` | UTF-16 @0x3e6a (`#US`) | 2 | Support — **W4-c correction** |
| `%CODE_BLOCK_1%` | UTF-16 @0x3e8c (`#US`) | 2 | Support — 0 hits corpus-wide |
| `GrabberBuilder.Resources.stringSource.txt` | ascii @0x3D62 (`#Strings`) | 2 | Support — 0 hits corpus-wide |
| `made by NightfallGT \| github.com/NightfallGT` | ascii @0xab27 (stub source) | 2 | Support — known public lineage |
| `ip4.seeip.org` | ascii @0xa4ae (stub source) | 1 | Support — shared: mercurial, blitzed-stealer |
| `Compiling Tokengrabber..` | UTF-16 @0x3e24 | 2 | Support (evidence in extractor) |
| `stringSource` | @0x3093 / `#US` 0x46e6 | — | evidence in extractor |

Lineage notes — the W4-c correction and cross-family fires:

* **W4-c correction (the one material one):** W3-b scored `%INSERT_WEBHOOK%`
  as corpus-unique weight 3; the W4-c whole-corpus re-scan found it **also
  in `mercurial/mercurial-grabber-v1-03-7z/Mercurial.Grabber.v1.03/
  Mercurial.exe`** — the placeholder is a **shared NightfallGT-lineage
  builder marker** (weight 2, support-only). `GrabberBuilderCODE` remains
  kudeta-only (weight 3 stands). The `K.T.G` title and NightfallGT footer
  remain corpus-unique (the footer is a known public-lineage token, so
  weight 2).
* The suite header's demotion note lists exactly the not-family-exclusive
  anchors confined to the supporting rule: `%INSERT_WEBHOOK%`, the
  NightfallGT footer and `ip4.seeip.org`.
* **No entry for this family in `work/demotion_log.json`.**
* Cross-family fires in the v0.3 FP matrix for the single kit binary:
  `Kudeta_Suite`/`_Support` (the sibling rules for the same kit —
  expected) and **`Mercurial_Suite_Support`** — the Mercurial grabber
  shares the NightfallGT-lineage constants (`%INSERT_WEBHOOK%`,
  `ip4.seeip.org`, footer), exactly matching the W4-c correction.

## 5. Extractor — `toolsrc/kudetaextractor` (binary: `extractors/Kudeta`)

There is **no separate kudeta-token-grabber extractor**: the shipped
`kudetaextractor` explicitly covers **both reports**
(`work/analysis/kudeta` + `work/analysis/kudeta-token-grabber` — "ONE
extractor covers both reports" per its header and the validation record).

```
Usage:   kudetaextractor <sample-path>
Output:  [Kudeta] progress lines on stdout
         Kudeta_extractor_output.json written to the CWD and announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also for non-PE / not-family); non-zero
         only for operational failures
```

For this family's key the extractor's logic is:

* **Builder leg** — family markers: the `K.T.G` title,
  `Compiling Tokengrabber..`, the three placeholders, the `stringSource`
  resource name, the NightfallGT footer, `ip4.seeip.org` ⇒ variant
  `builder` (blank webhook — no live IOC).
* **Built-stub leg** — `GrabberBuilderCODE` namespace token in `#Strings`;
  webhook = first `#US` string matching
  `^https://(discord|discordapp)\.com/api/webhooks/[\w/]+`; startup flag
  = `Discord Token Grabber` Run-key literal; fake-error pair from the
  MessageBox literals; exfil schema fixed (SendToken JSON embed). The PE
  parse locates the `BSJB` CLR blob by scan (robust against the
  `NumberOfRvaAndSizes=0` quirk).
* **JSON output shape:** `tool, version, input, family, identified,
  components[{type,detail}], config{fields{}}, iocs{}`.

Parsed statically — never executed, no network, no writes outside the CWD
JSON artifact.

## 6. IOCs

**None.** No live webhook/token/gate is embedded in the shipped material
(the builder ships blank; no built stub exists in the corpus). Functional
URLs only (not C2):

| kind | value | source |
|---|---|---|
| token validation API | `https://discordapp.com/api/v8/users/@me` | stub source |
| avatar CDN | `https://cdn.discordapp.com/avatars/` | stub source |
| IP service | `https://ip4.seeip.org` | stub source (shared: mercurial, blitzed) |
| persistence key | `HKCU\…\CurrentVersion\Run` → `Discord Token Grabber` | stub source |
| brand title | `K.T.G \| Kudeta Token Grabber` | builder `#US` |
| lineage footer | `made by NightfallGT \| github.com/NightfallGT` | stub source @0xab27 |
| UI strings (builder) | `Compiling Tokengrabber..`, `Webhook:`, `Test`, `Add to Startup`, `Fake Error`, `Edit Icon`, `Exe Name`, `Build` | builder `#US` (`_w3b/kudeta_us.txt`) |

## 7. Validation record

**Validation record pending** — `work/validations/kudeta-token-grabber.json`
does not exist for this key (nothing to quote; no record was invented).

For context (cross-reference, not a substitute): the shared extractor was
validated under the sibling key `kudeta`
(`work/validations/kudeta.json`): the real builder binary `fc7e82dc…f286`
→ `identified: true`, variant `builder`; the built-stub leg exercised on a
synthetic copy (`GrabberBuilderCODE` into `#Strings`, webhook + Run-key
literal into `#US`) → `built_sample` with webhook IOC + startup flag;
negative control `MetroFramework.dll` → not identified; `go build` +
`go vet` clean. See `docs/families/Kudeta.md` §7 for the full record.

## 8. Limitations & known gaps

1. **Built-stub layout is source-derived:** no real stub exists to
   byte-verify the `#US` webhook-literal claim — that one extractor step is
   MEDIUM confidence (source-proven, not byte-proven).
2. **One binary, thin rules:** the family has exactly one real binary in
   the corpus; the rules are thin but precise (two weight-3 anchors).
3. **Shared NightfallGT lineage:** `%INSERT_WEBHOOK%`, the NightfallGT
   footer and `ip4.seeip.org` are shared with Mercurial (and blitzed for
   the IP service). A re-branded Kudeta builder (different title +
   namespace) would evade both weight-3 anchors and classify only as
   NightfallGT-lineage.
4. **Fake-error text composed at runtime:** `%CODE_BLOCK_1/2%` content is
   composed from UI fields at build time — the exact IL of the fake-error
   MessageBox in stubs is not pre-computable from static material.
5. **Actor unknown:** no author/credits beyond the NightfallGT footer and
   "The Kudeta" strings; who "The Kudeta" is, or whether other versions
   (runtime-.NET, obfuscated) shipped, is unknown.
6. **Malformed-header caveat:** the builder's `NumberOfRvaAndSizes=0`
   breaks data-directory-based parsing; tooling must `BSJB`-scan (the
   extractor does). Naive PE parsers may mis-triage the builder as
   non-.NET.
