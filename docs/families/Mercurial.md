# Mercurial — family reference

Mercurial Grabber v1.03 is the second **NightfallGT-lineage** builder in
this corpus (besides Kudeta Token Grabber): a 3.36 MB .NET WinForms
**builder** with Bunifu UI (Costura-compressed Bunifu DLLs embedded —
hence the size) that generates console-subsystem stubs at build time via
CodeDom (`csc /win32icon:`). The stub source is embedded as a raw ASCII
C# blob (managed resource under `Mercurial.Properties.Resources`, ~0x2a000
in `.text`, 262 144 B / 2 636 lines — extracted statically to
`mercurial_stub_source.cs`); the builder substitutes **15 splice
placeholders** — `%INSERT_WEBHOOK%` (the only secret) plus
`%FAKE_ERROR%`, `%HIDE_CONSOLE%`, `%CHECK_DEBUG%`, `%CHECK_REGISTRY%` and
`%CHECKBOX1..8,10,11` (Roblox, Minecraft, cookies, passwords, product
key, hardware, screenshot, IP, startup, tokens) — then compiles. In a
built stub the webhook is a plaintext UTF-16 literal in the `#US` heap.
Stub capabilities: Discord tokens (leveldb + jose-jwt-style AES-GCM),
Chrome passwords/cookies (DPAPI + AES-GCM v10/v20 BCrypt), Minecraft
`launcher_profiles.json`/`launcher_accounts.json`, Roblox
`.ROBLOSECURITY` cookie, screenshot, IP geo, product key, hardware info,
startup. The builder PE corrupts `SizeOfOptionalHeader` (47870) as an
anti-ildasm trick. **No crypto on the config path** — the webhook is
plaintext throughout.

## 1. Family overview

* **Lineage:** NightfallGT family — stub footer
  `Mercurial Grabber | github.com/nightfallgt/mercurial-grabber`; builder
  About strings `Developer: NightfallGT`,
  `GitHub: github.com/NightfallGT`, `Discord Server:
  discord.gg/e8Qy8JKbUK` (readme.txt repeats the invite). Mercurial is the
  second NightfallGT-derived builder in the corpus besides **Kudeta
  Token Grabber** (which also uses `%INSERT_WEBHOOK%` — the W4-c
  cross-check confirmed the shared marker).
* **Component:** a single 3.3 MB .NET **builder** exe (WinForms + Bunifu
  UI). Stub generated at build time by CodeDom (`csc`, `/win32icon:`),
  console subsystem. No stub binary ships in the corpus.
* **Language:** C#/.NET Framework, machine 0x14c (x86), 3 sections, no
  overlay.
* **Anti-analysis:** `SizeOfOptionalHeader = 47870` (corrupted — the same
  anti-ildasm trick as the melt/kudeta-lineage kits); sections must be
  read at the standard PE32 offset. Stub has anti-debug
  (`%CHECK_DEBUG%`), an anti-VM registry sweep
  (vmware/virtualbox/qemu/xen strings), optional fake error, optional
  console hide.
* **Stub capabilities (from the embedded source):** Discord tokens
  (leveldb + AES-GCM jose-jwt style), Chrome passwords + cookies (DPAPI +
  AES-GCM v10/v20 via raw BCrypt), Minecraft
  `launcher_profiles.json`/`launcher_accounts.json`, Roblox Studio
  `.ROBLOSECURITY` registry cookie, screenshot `Capture.jpg`, IP geo via
  `ip4.seeip.org`, Windows product key, hardware-info embed, startup
  persistence, webhook avatar `https://i.imgur.com/vgxBhmx.png`,
  webhook username "Mercurial Grabber".
* **Exfil:** Discord webhook only (multipart `SendData` posts files
  directly to the webhook; no file-host mirrors).
* **Components inventory** (`x/mercurial/mercurial-grabber-v1-03-7z/
  Mercurial.Grabber.v1.03/`):

| file | role | size | sha256 |
|---|---|---|---|
| `Mercurial.exe` | builder (Bunifu WinForms) — the only real family binary | 3 361 280 | `890fd59af3370e2ce12e0d11916d1ad4ee9b9c267c434347dbed11e9572e8645` |
| `readme.txt` | usage note + operator Discord invite | 64 B | — |

Builder internals (hand-parsed): `BSJB` @0x3112fc; streams `#~`
0x311368/0x19fc, `#Strings` 0x312d64/0x2f2c, `#US` 0x315c90/0x37b4;
embedded stub source = raw ASCII C# blob at file offset ~0x2a000–0x6a000
inside `.text` raw; `.rsrc` @0x319e00 (icons), `.reloc`.

## 2. Kit provenance

Ultimate-Stealer-Collection batch — **one builder + one readme**, samples
only. The kit is a closed-source distribution of an open upstream
(`github.com/nightfallgt/mercurial-grabber` — footer string names the
repo); About strings name "NightfallGT" as developer and
`discord.gg/e8Qy8JKbUK` as the operator/support server. The kit shares the
`%INSERT_WEBHOOK%` builder archetype with Kudeta (see
`docs/families/KudetaTokenGrabber.md`): the two builders are
mechanistically identical — replace-then-CodeDom-compile — so the
built-stub extraction vector proven on one transfers to the other
(design-level claim, §8). No sale thread or price survives; the readme is
a 64-byte usage note.

## 3. Technical analysis

### Config storage — splice placeholders

* **In the builder:** nothing persisted — the webhook URL is a WinForms
  textbox (`Webhook URL to send data`); features are checkboxes, passed
  at build time.
* **In the embedded stub source (byte-verified):**
  `public static Webhook wh = new Webhook("%INSERT_WEBHOOK%");` at
  stub_source.cs:950 — the only secret. The full placeholder set (15,
  counted in the real source):

```
%INSERT_WEBHOOK%   webhook URL (only secret)
%FAKE_ERROR%       fake-error MessageBox splice
%HIDE_CONSOLE%     ShowWindow(SW_HIDE)
%CHECK_DEBUG%      Debugger.IsAttached exit
%CHECK_REGISTRY%   anti-VM registry sweep
%CHECKBOX1%  // Roblox          %CHECKBOX2%  // Minecraft
%CHECKBOX3%  // Cookies          %CHECKBOX4%  // Passwords
%CHECKBOX5%  // Product Key      %CHECKBOX6%  // hardware
%CHECKBOX7%  // Capture Screen   %CHECKBOX8%  // Grab IP
%CHECKBOX10% // Add to startup   %CHECKBOX11% // Grab Tokens
```

(`%CHECKBOX9%` is absent — numbering skips 9; 11 checkboxes map to 10
markers; noted for implementers.)
* **Builder↔stub coupling:** the builder replaces each `%X%` token in the
  stub source (feature = splice of the call; splice targets visible in
  builder `#US`: `Browser.StealPasswords();`, `GrabToken();`,
  `GrabIP();`, `StartUp();`), then CodeDom `csc /win32icon:<file>`
  compiles the assembled source.
* **In built stubs:** the webhook is a **plaintext UTF-16 literal in the
  `#US` heap** (csc output) — `new Webhook("https://discord.com/api/
  webhooks/…")`; enabled features keep their method-call markers
  (`GrabToken` / `Browser.StealPasswords` / `GrabIP` / `StartUp` /
  `Roblox` / `Minecraft` / `Capture` / `ProductKey` / `Detect*` /
  `HideConsole`) referenced in `#Strings`.

### Crypto

* **Config: NONE.** The webhook is inserted as a plaintext string literal
  (injection simulated on the real extracted source — §5); no key
  material anywhere on the config path.
* **Victim-data crypto (stub source):** DPAPI + AES-GCM via raw BCrypt
  (jose-jwt-style `AesGcm.Encrypt`, stub_source.cs:5–50) for modern
  Discord local-state token decryption and Chromium v20 values. **No
  hard-coded keys.**

### Verification run (real bytes)

```
AFTER INJECTION -> new Webhook("https://discord.com/api/webhooks/998877665/MERCURY_TEST_TOKEN")
FEATURE SPLICE  -> GrabIP();
placeholders in source: 15 (%INSERT_WEBHOOK% + 14 others)
```

The stub source was extracted from the shipped builder and the builder's
replace+splice transform simulated exactly. No built stub ships in the
corpus → the `#US`-literal webhook claim on a real csc output is
design-verified only (same situation as kudeta).

## 4. YARA suite — `rules/mercurial_suite.yar`

2 public rules, PE-guarded (`uint16(0) == 0x5A4D`), `meta.family =
"Mercurial Grabber"`.

| Rule | Weight | Detects what | Condition |
|---|---|---|---|
| `Mercurial_Suite` | 3 (high conf.) | `Mercurial Grabber \| github.com/nightfallgt/mercurial-grabber` (embed footer), `https://i.imgur.com/vgxBhmx.png` (fixed webhook avatar), `discord.gg/e8Qy8JKbUK` (operator invite), `%CHECKBOX8%` (splice-cluster exemplar) | MZ and 1-of-4 |
| `Mercurial_Suite_Support` | 1 (low conf.) | 2-of-4: `%CHECK_REGISTRY%`, `%HIDE_CONSOLE%`, `%INSERT_WEBHOOK%`, `ip4.seeip.org` | MZ and 2-of-4 |

Anchor table (whole-corpus `rg -a -F`, 17k files + UTF-16 scans of
kudeta/melt/vulturi/muck):

| anchor | kind | in (offset) | FP result | placement |
|---|---|---|---|---|
| `Mercurial Grabber \| github.com/nightfallgt/mercurial-grabber` | string | stub source :1802–1828 | 0 hits — UNIQUE | Suite |
| `https://i.imgur.com/vgxBhmx.png` | string | stub source :1802–1844 | 0 hits — UNIQUE | Suite |
| `discord.gg/e8Qy8JKbUK` | string | readme.txt + builder `#US` 0x3176d3 | 0 hits — UNIQUE | Suite |
| `%CHECKBOX8%` / `%CHECKBOX1%` (splice markers) | string | stub source Main() | 0 hits — UNIQUE | Suite |
| `%CHECK_REGISTRY%` / `%HIDE_CONSOLE%` / `%FAKE_ERROR%` | string | stub source Main() | 0 hits | Support (w2) |
| `%INSERT_WEBHOOK%` | string | builder `#US` 0x315e98 + stub source :950 | **SHARED** with kudeta builder + blackcap/muck builders — NightfallGT-lineage marker | Support (w2) |
| `ip4.seeip.org` | string | stub source :1203 | shared (kudeta, blitzed) | Support (w1) |
| `Developer: NightfallGT` / `github.com/NightfallGT` | string | builder `#US` 0x31765f/0x317693 | kudeta stub has the same footer text → lineage (w2) | evidence/extractor |

Lineage notes (demotions / cross-family fires):

* **No entry for mercurial in `work/demotion_log.json`.** The suite header
  demotes the two non-exclusive anchors by design: `%INSERT_WEBHOOK%`
  (shared NightfallGT-lineage builder marker — fires on the kudeta
  builder too) and `ip4.seeip.org` (shared with kudeta + blitzed).
* Cross-family fires in the v0.3 FP matrix — the mirror of the kudeta
  relationship in both directions:
  * **Inbound on `Mercurial.exe`:** `Kudeta_Suite_Support` and
    `KudetaTokenGrabber_Suite_Support` both fire (the shared
    NightfallGT-lineage constants).
  * **Outbound:** `Mercurial_Suite_Support` fires on the kudeta builder
    (`Kudeta Token Grabber.exe`).
  * Self-hits: `Mercurial.exe` → `Mercurial_Suite` + `_Support`.
* Rule design (per the analysis recommendation): the weight-3 anchors
  work on any file (builder, stub, or unpacked source); the lineage tier
  is `%INSERT_WEBHOOK%` + `Developer: NightfallGT` shared with kudeta.

## 5. Extractor — `toolsrc/mercurialextractor` (binary: `extractors/Mercurial`)

```
Usage:   mercurialextractor <sample-path>
Output:  [Mercurial] progress lines on stdout
         Mercurial_extractor_output.json written to the CWD and announced
         with KSEXTRACT:JSONFILE:<path>
Exit:    0 = ran to completion (also when not family); non-zero only for
         operational failures
```

Go; static byte-level parsing only — the sample is never executed. The
section table is re-read at the standard PE32 offset when the metadata
lookup fails (the anti-ildasm `SizeOfOptionalHeader` corruption).

* **Identification (family-specific anchors only):** weight-3 embed
  footer / imgur avatar / operator invite / the `%CHECKBOXn%` splice
  cluster; weight-2 `%CHECK_REGISTRY%` `%HIDE_CONSOLE%` `%FAKE_ERROR%`
  `%CHECK_DEBUG%`. The lineage-shared `%INSERT_WEBHOOK%`,
  `Developer: NightfallGT` and `ip4.seeip.org` never identify this family
  alone (kudeta + blackcap/muck share them). Splice placeholders are
  matched with a `%[A-Z0-9_]{4,}%` filter (≥4-char tokens) to keep
  Costura binary noise like `%K%`/`%V%` out of the set.
* **Builder leg:** read the managed-resources blob (raw ASCII source
  ~0x2a000 in `.text`), regex the placeholder tokens; placeholders
  intact ⇒ `builder`, unconfigured (no live webhook).
* **Built-stub leg:** parse PE → `BSJB` → `#US` heap → decode UTF-16
  entries → webhook = first
  `^https://(?:discord|discordapp)\.com/api/webhooks/[\w/-]+`;
  feature set = presence of method-call markers (`GrabToken`,
  `Browser.StealPasswords`, `GrabIP`, `StartUp`, `Roblox`, `Minecraft`,
  `Capture`, `ProductKey`, `DetectDebug`, `DetectRegistry`,
  `HideConsole`) in `#Strings`.
* **JSON output shape:** `tool, version, input, family, identified,
  components[], config{placeholders, fields{webhook, fake_error,
  hide_console, check_debug, check_registry, checkbox1..8,10,11}},
  iocs{gates[], other[]}`.

## 6. IOCs

The builder ships unconfigured — no webhook/token is embedded. Recovered
kit indicators:

| value | kind | source |
|---|---|---|
| `discord.gg/e8Qy8JKbUK` | operator/support Discord server — the only live actor artifact (readme + builder About) | readme.txt + builder `#US` 0x3176d3 |
| `https://i.imgur.com/vgxBhmx.png` | fixed webhook avatar on every stolen-data embed — attribution marker in all victim logs | stub source :1802–1844 |
| `https://ip4.seeip.org` | IP geo endpoint | stub source :1203 |
| webhook exfil only (multipart `SendData`) | infrastructure pattern | stub source |
| `Developer: NightfallGT`, `github.com/NightfallGT` | lineage credits | builder `#US` 0x31765f/0x317693 |
| builder UI strings | `Webhook URL to send data`, `Webhook is working` @0x316433, `mercurial logo` @0x317b0f | builder `#US` |

## 7. Validation record

From `work/validations/mercurial.json` (extractor validation, real corpus
target):

* **Target:** the real `Mercurial.exe` builder — `identified: true`,
  `exit 0`, built: true; variant `builder` with **15/15 splice
  placeholders intact** in the embedded stub source; the
  anti-ildasm standard-offset section fallback implemented and exercised.
* IOCs reported: gates (`https://i.imgur.com/vgxBhmx.png`,
  `https://ip4.seeip.org`) + other (`discord.gg/e8Qy8JKbUK`).
* **Built-stub `#US`-webhook vector: design-verified per the analysis**
  (no built stub exists in the corpus to byte-verify).
* **Negative control:** the kudeta builder (which shares
  `%INSERT_WEBHOOK%`/NightfallGT lineage) → correctly `identified: false`
  — the family gates hold against the closest lineage sibling.
* Build hygiene: `go build` + `go vet` clean.

## 8. Limitations & known gaps

1. **No built stub in corpus** — the `#US`-literal webhook claim is
   inferred from the csc pipeline (identical mechanism verified on the
   kudeta family analysis); no sample to byte-verify here.
2. **Resource entry name not decoded:** the builder's managed resource
   name for the stub source was not decoded from the resource manager —
   the raw blob was located by content at ~0x2a000; the entry name is
   presumed similar to kudeta's `stringSource` (unverified).
3. **Numbering gap:** `%CHECKBOX9%` is absent in the source (numbering
   skips 9) — 11 checkboxes map to 10 markers; documented for implementers
   writing splicers.
4. **Lineage ceiling:** `%INSERT_WEBHOOK%`, `Developer: NightfallGT`,
   `ip4.seeip.org` are shared with kudeta (and blackcap/muck builders for
   the webhook token). Only the Mercurial-specific anchors (footer, imgur
   avatar, invite, `%CHECKBOXn%` scheme) separate the families; a
   de-branded NightfallGT-lineage builder scores only as lineage.
5. **Costura payload not inventoried:** the Costura-compressed Bunifu
   DLLs inside the 3.36 MB builder were not individually inventoried
   (third-party UI libraries, not malware).
6. **Builder-only corpus ⇒ no per-build IOCs:** the operator webhook is
   typed at build time and never persisted in the builder binary, so no
   campaign endpoint can be recovered from kit material.
