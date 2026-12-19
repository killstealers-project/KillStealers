# Rahid Stealer ("Rahid RAT v2.0" / "Raxid's Stealer") — family reference

Rahid Stealer is a **Telegram-C2 stealer + RAT** kit built on a fork of
**Umbral Stealer v1.3** (Blank-c) rebranded as "Raxid's Stealer", shipped
not as a classic builder but as a **dnlib patcher**: `PatcherGUI.exe`
(.NET 9 WinForms + dnlib 4.5.0) walks the payload templates
(`og.exe`/`og2.exe`, .NET Framework 4.x x86, `Umbral.payload` namespaces
left un-renamed) and swaps two placeholder `ldstr` operands —
`BOTTOKENHERENIGGA` → Telegram bot token, `CHATIDPLSNIGGA` → chat id —
writing `Built.exe`. The payload is a full TG-bot RAT (multi-PC
management, keylogger, mic/screen/livecam capture, file manager, XMRig
miner deployment, USB/LAN/Discord/e-mail spreading, watchdog
resurrection, and **MBR corruption on deletion/reboot**) plus the
inherited Umbral AES-256-GCM config chain. The extractor recovers the
token/chat-id slots (patched or placeholder), decrypts the Umbral config
(version/mutex), tells the two templates apart, and classifies patcher vs
payload.

## 1. Family overview

* **Family / versions:** "Rahid Stealer" / "Rahid RAT v2.0"; payload
  embeds Umbral-style version literal `v1.3` (inherited) and banners
  `Rahid RAT v2.0` (help banner, #US[969]) and `Raxid's Stealer`
  (#US[159]).
* **Language / runtime:** patcher = C# **.NET 9** WinForms (deps dnlib
  4.5.0); payload templates = .NET Framework 4.x **x86**
  (Umbral.payload-derived).
* **Packer:** none; the templates retain the `Umbral.payload` namespaces
  (not renamed).
* **Actor hints:** patcher window title **"TROONIUM88 KYG"** and "Rahid
  Stealer PATCHER" — distributor/cracker handle **TROONIUM88**; template
  placeholder names `BOTTOKENHERENIGGA` / `CHATIDPLSNIGGA`. Note:
  TROONIUM88 is the *same cracker handle* that appears in the cracked
  CripStealer edition — see §4 lineage notes.
* **Capability highlights (payload):**
  * full TG-bot RAT: multi-PC management (`/bots`, `/all`, `/target`),
    keylogger, mic/screen/livecam capture, file manager,
    upload/download, process kill, power control, browser control,
    stealth (hide + watchdog);
  * watchdog resurrection via `wd_*.cmd` + WMI command-line monitoring;
  * **MBR corruption on deletion/reboot** (`echo. > \\.\PhysicalDrive0`);
  * **XMRig miner deployment** — downloads official xmrig 6.21.0 from
    github, default pool `pool.supportxmr.com:3333`;
  * USB/LAN/Discord/e-mail spreading; Defender disable (embedded
    PowerShell block); hosts-file AV-site blocking (Umbral blocklist).
* **First-seen:** nothing in the kit is externally dateable; no claim.

Components inventory (`rahid-stealer-7z/`):

| role | path | size | sha256 |
|---|---|---|---|
| patcher (builder) | `PatcherGUI.exe` (+ `PatcherGUI.dll`, .NET 9) | 156 160 | `d74585b37b0301006e61f2c7a9ec251fc07daf165bc5aca7d7a8d74d1c8542ea` |
| patcher IL | `PatcherGUI.dll` | 12 800 | `d4a16f08b3ab42f6f422cda333e9eebad17be87a1365c5efa97a7c4ab91d305b` |
| dependency | `dnlib.dll` (4.5.0) | 1 182 720 | `3b88e0948e2a6c49e5372c7e7d27817f5d2fb7ffed949b40cc98a2e5037b73ef` |
| payload template A | `og.exe` (stealer+RAT) | 469 504 | `122f5bc70d9e30ba337a88831c5f69160544cfd4dc371f3cd6d3fc0099f5a055` |
| payload template B | `og2.exe` | 469 504 | `ea800754ea7373a7ceda253a26b89b16d99741f35ec62cd654916bd088ec7faf` |

`og.exe` vs `og2.exe` differ in **exactly one byte** (0x76D9:
`ldc.i4.s 0x16` vs `0x17`) — the RAT-mode build-variant flag;
PatcherGUI offers "RAT Mode" and references both templates (#US[9]/[10])
— it selects the template file per mode. Built output is named
`Built.exe` ("Patched successfully!").

## 2. Kit provenance

The kit arrived in the Ultimate-Stealer-Collection batch as
`rahid-stealer-7z/`. Lineage: the payload is a fork of **Blank-c's
Umbral Stealer v1.3** with a Telegram RAT bolted on — the
`Umbral.payload` namespaces, `.ligma` temp path, Umbral AV-site blocklist
and ip-api parameter style all survive un-renamed. The patcher carries
the distributor handle **TROONIUM88** ("KYG"), the same cracker signature
that appears in the cracked CripStealer kit in this corpus. No sale
thread, README or channel credits ship with the kit; authorship is
otherwise unattributed.

All KillStealers deliverables were re-derived by fresh static analysis of
the five binaries; the config crypto was **decrypt-run verified on the
real `og.exe` bytes** (§4) and the placeholder offsets byte-verified.

## 3. Technical analysis

### Config storage (byte-verified)

* **C2 config = two placeholder `ldstr`s in the payload `#US` heap**
  (UTF-16LE):
  * `BOTTOKENHERENIGGA` at file offset **0x54696** → replaced by the TG
    **bot token**
  * `CHATIDPLSNIGGA` at file offset **0x546BA** → replaced by the TG
    **chat ID**

  PatcherGUI (dnlib `ModuleDefMD`, `get_Operand`, opcode `ldstr` —
  identifiers `PatchButton_Click`, `Operand`, `OpCode`, `enable`) walks
  instructions and swaps the operands; writes `Built.exe`. After
  patching, **the token and chat id are plaintext** in `#US` (no
  crypto).
* **Umbral-inherited AES-GCM config stays in the same binary** (Settings
  cctor): base64 `ldstr` key/IV + encrypted values (§ below).
* No webhook slot exists in this fork — exfil/stealer reporting goes
  **entirely via the TG bot** (`/sendMessage` with HTML messages,
  `sendDocument` for logs).

### Crypto (decrypt-run verified on real bytes)

Inherited Umbral chain: **AES-256-GCM**; ciphertext values are
`base64(ct ‖ 16B tag)`. Decrypted on the real `og.exe`:

* key `ldstr` `aERWeDd5NGgyNmN1OG1MaE9wa1VFeEFaQVlISG1PMzc=` → 32 B
  `hDVx7y4h26cu8mLhOpkUExAZAYHHmO37`
* iv `ldstr` `aERWeDd5NGgyNmN1` → 12 B `hDVx7y4h26cu`
* `uidMnSMtVdqVGdKza/DX8OZXm7g=` → `v1.3` (version) — **GCM tag
  verified**
* `p10knC6o9dy3zNXs6lrvvKOFtlK//K8iZImU56wrHpYGAb8L` →
  `kKF2NkSUBcfDtEavvyw1` (mutex, 20-char alphanum) — **GCM tag verified**

### C2 / delivery protocol

Telegram Bot API long-poll loop:
`https://api.telegram.org/bot{0}/getUpdates?offset={1}&timeout={2}`
(#US[470]); file downloads via
`https://api.telegram.org/file/bot…` (#US[468]); HTML `/sendMessage`
reports + `sendDocument` for logs. Geo via
`http://ip-api.com/json/?fields=225545545`; connectivity check
`https://gstatic.com/generate_204`.

### Destructive & stealth behaviors

* **MBR corruption** when the RAT is deleted/killed/rebooted:
  `echo. > \\.\PhysicalDrive0` (#US[592,593,544]) with banner
  `RAHID STEALER: Reboot detected - corrupting MBR...`.
* Watchdog: `wd_*.cmd` resurrection + WMI command-line monitoring;
  RunOnce persistence key name **`RahidShutdownHook`** (#US[548]).
* Defender disable: embedded PowerShell (registry + services +
  SmartScreen + firewall); hosts-file AV-site blocklist (Umbral).

## 4. YARA suite — `rules/rahidstealer_suite.yar`

Two rules, both PE-guarded (`uint16(0) == 0x5A4D`):

| Rule | Weight | Detects what |
|---|---|---|
| `RahidStealer_Suite` | 3 | any of: `BOTTOKENHERENIGGA` / `CHATIDPLSNIGGA` (wide placeholders), `Rahid RAT v2.0` (help banner, survives build), `TROONIUM88 KYG` (patcher title), `Raxid's Stealer` (wide banner) |
| `RahidStealer_Suite_Support` | 1 | `2 of them`: `Rahid Stealer PATCHER` (patcher UI title), `RahidShutdownHook` (wide), `pool.supportxmr.com:3333`, `UmbralMutex` |

Anchor table (anchor → context → weight):

| anchor | kind | context | weight | exclusive? |
|---|---|---|---|---|
| `BOTTOKENHERENIGGA` | wide | placeholder slot, og.exe/og2.exe/PatcherGUI.dll | 3 | yes |
| `CHATIDPLSNIGGA` | wide | placeholder slot | 3 | yes |
| `Rahid RAT v2.0` | wide | RAT help banner #US[969] (survives build) | 3 | yes |
| `TROONIUM88 KYG` | ascii | patcher window title | 3 | yes (full string; see note) |
| `Raxid's Stealer` | wide | stealer report banner #US[159] | 3 | yes |
| `Rahid Stealer PATCHER` | ascii | patcher UI title | 2 | yes |
| `RahidShutdownHook` | wide | RunOnce persistence name #US[548] | 2 | yes |
| `pool.supportxmr.com:3333` | ascii | default XMR pool (#US[1136]) | 2 | yes (also IOC) |
| `UmbralMutex` / `umbral_*.log` / `Umbral.payload` / `.ligma` | — | inherited Umbral markers | 1 (support) | **no — Umbral lineage, shared with upstream Umbral family** |

**Lineage notes.**

* **Umbral lineage markers are support-only by design:** the payload is a
  straight Umbral fork, so `UmbralMutex`, `umbral_*.log` and the
  `Umbral.payload` namespace all fire on genuine Umbral samples too.
  They live only in the weight-1 supporting rule and never identify
  Rahid alone; identification rests on the Rahid/Raxid/TROONIUM-KYG
  strings and the placeholder slots.
* **TROONIUM88 is a cracker, not a family:** the FP matrix records
  `CripStealer_Suite` firing on our `PatcherGUI.dll` — the CripStealer
  (cracked edition) suite anchors on the bare handle `TROONIUM88`,
  which the same cracker burned into both kits. The Rahid rule therefore
  uses the *full* window title `TROONIUM88 KYG` (Rahid-exclusive) rather
  than the bare handle.
* **Generic wallet-extension meta rule** `META_WALLET_EXTENSION_HUNT` fires
  on `og.exe`/`og2.exe` — expected for any wallet-stealing payload;
  wallet-extension lists are cross-family by nature and never used by
  this suite.

## 5. Extractor — `toolsrc/rahidstealerextractor` (binary: `extractors/RahidStealer`)

```
Usage:   extractors/RahidStealer <sample-path>
Output:  [RahidStealer] progress lines on stdout
         RahidStealer_extractor_output.json in the CWD
         KSEXTRACT:JSONFILE:<path> marker line
Exit:    0 = ran to completion (also for identified:false), 1 = operational failure, 2 = usage
```

Go, stdlib + shared `grabberkit`. Identification gates: the placeholder
pair, the banners (`Rahid RAT v2.0`, `Raxid's Stealer`), the patcher
titles (`TROONIUM88 KYG`, `Rahid Stealer PATCHER`) and
`RahidShutdownHook` — ASCII or UTF-16LE. The Umbral lineage markers are
never gates.

On a PE it walks the `#US` heap (dual ASCII/wide decode) and:

1. **C2 slots:** `ldstr` matching `^\d{8,10}:[\w-]{35}$` → bot token;
   nearby numeric `ldstr` → chat id (both reported as IOCs); intact
   placeholders → `placeholder_fields` (unpatched template).
2. **Umbral AES-256-GCM config:** finds the base64 `ldstr` key/IV pair
   (32 B / 12 B) and decrypts `base64(ct‖tag)` values — version, mutex.
3. **Component classification:** patcher (`TROONIUM88 KYG` /
   `Rahid Stealer PATCHER` present → component `builder`) vs payload
   (RAT banners → component `stub` with full capability detail).
4. **RAT-mode flag:** on 469 504-byte payloads reads byte 0x76D9 —
   `0x16` (og.exe template) vs `0x17` (og2.exe template).
5. **IOC literals:** xmrig download URL, TG API endpoints, ip-api,
   gstatic, supportxmr pool, plus the MBR-corruption indicator when
   `PhysicalDrive0` is present.

Variants: `built_sample` (patched token present) / `patcher_builder`
(PatcherGUI assembly) / `unpatched_template` (placeholders intact) /
`identified_no_config`. JSON output shape (shared grabberkit envelope):
`tool, version, input{path,size,sha256}, family, identified, variant,
components[], config{fields{tg_bot_token,tg_chat_id,mutex,version,
rat_mode_flag,…}, encrypted_values[{field,base64,plaintext,decrypted}],
placeholder_fields[]}, crypto[{scheme,notes}], iocs{gates[],other[]},
notes`.

## 6. IOCs

| kind | value | source |
|---|---|---|
| infra | `pool.supportxmr.com:3333` (default XMR pool) | og.exe #US[1136] |
| download | `https://github.com/xmrig/xmrig/releases/download/v6.21.0/xmrig-6.21.0-msvc-win64.zip` | og.exe #US[1142] |
| infra | `https://api.telegram.org/bot{0}/getUpdates?offset={1}&timeout={2}` (long-poll C2) | og.exe #US[470] |
| infra | `https://api.telegram.org/file/bot…` (file download) | og.exe #US[468] |
| infra | `http://ip-api.com/json/?fields=225545` | og.exe |
| infra | `https://gstatic.com/generate_204` (connectivity check) | og.exe |
| destructive | MBR wipe `echo. > \\.\PhysicalDrive0` on RAT deletion/kill/reboot | og.exe #US[592,593,544] |
| tool | Defender-disable PowerShell script (registry + services + SmartScreen + firewall) | og.exe #US[566] |
| persistence | RunOnce value `RahidShutdownHook`; watchdog `wd_*.cmd` | og.exe #US[548] |

No live bot token / chat id exists in the corpus — the templates ship
placeholders only (by design of the kit); per-build values are
operator-supplied through the patcher.

## 7. Validation record

`work/validations/rahid-stealer.json` — **real-binary validation** on the
kit's payload templates:

* **Target:** `rahid-stealer-7z/og.exe`; exit 0, `identified: true`.
* **Config keys:** `tg_bot_token, tg_chat_id, mutex, version,
  rat_mode_flag, placeholder_fields, encrypted_values`.
* **Crypto:** Umbral AES-256-GCM chain decrypted **with tag
  verification** → version `v1.3` + mutex `kKF2NkSUBcfDtEavvyw1`
  (matches the analysis decrypt-run).
* **Templates distinguished:** `rat_mode_flag` 0x16/0x17 separates
  og.exe/og2.exe.
* **Component coverage:** `PatcherGUI.dll` classified
  `patcher_builder` (dnlib ldstr patcher); `PatcherGUI.exe` (native
  apphost, no CLR header) and the `dnlib.dll` third-party dependency
  correctly **not** identified (documented negatives).
* **IOC capture:** xmrig download URL, TG API endpoints, ip-api,
  gstatic (gates); Defender-disable script, supportxmr pool, MBR
  corruption indicator (other).

## 8. Limitations & known gaps

1. **No built sample in the corpus:** `Built.exe` outputs (patched
   token/chat) were never shipped; the built-sample extraction path is
   exercised only by the placeholder detection + regex shape, not on a
   real patched binary.
2. **RAT-mode byte semantics inferred:** the single differing byte
   (0x76D9, `ldc.i4.s` 0x16 vs 0x17) is presumed to be the RAT-mode
   selector; the IL was not fully decoded. Whether "RAT Mode" selects
   og2.exe vs og.exe is strongly implied by PatcherGUI's `#US` but not
   proven from IL.
3. **Patcher splash not analyzed:** `ShowSplashAsync` may carry
   additional behavior.
4. **Umbral lineage ceiling:** a Rahid build with the Rahid/Raxid
   banners stripped would score Umbral-lineage (UmbralMutex/`.ligma`
   anchors), not RahidStealer — by design.
5. **Stealer+RAT co-residence:** og.exe contains BOTH the stealer report
   machinery ("Raxid's Stealer" v1.3-style embeds) and the full RAT
   command router; which modules the stealer side actually enables is
   not separately enumerated.
6. **No attribution beyond TROONIUM88:** the KYG suffix reading
   ("kit-your-gang"?) is a guess; no sale channel or price info exists
   in the kit.
