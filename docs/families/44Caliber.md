# 44CALIBER Stealer — family reference

44CALIBER Stealer is a small RU-actor **source-only** credential-stealer kit
(.NET Framework 4.x C#, WinForms-free console project): there is no builder, no
panel and no shipped PE — every campaign build is produced by editing
`Config.cs` / `DiscordWebhook.cs` in the kit source and compiling with
VS/msbuild. It is a direct derivative of **Reborn Stealer 2021** (README credit:
`github.com/PyluOtBabylu/Reborn-Stealer-2021-SOURCE`) and shares its C#
namespace `youknowcaliber`, AES password and KDF salt with the RLStealer corpus
(same lineage). Exfiltration is a single Discord webhook (multipart POST of a
ZipCrypto-protected log archive). Actor hints are everywhere in the kit:
zip comment `44 CALIBER STEALER`, banner "Maded by ChaosInsurgency |
lolz.guru/thanatophobia", Telegram `@chaosinsurgency`, and an XMR donation
wallet in the README. The KillStealers extractor recovers the compile-time
config fields from a compiled build's `#US` string heap (webhook, UA, username,
avatar, zip password, AES key), decrypts recovered VimeWorld log blobs with the
verified KDF chain, and also parses a raw kit-source drop directly.

## 1. Family overview

* **Name / version:** 44CALIBER Stealer (a.k.a. 44Caliber / "youknowcaliber").
* **Language / runtime:** C# targeting .NET Framework v4.x (`.csproj`), x86
  friendly AnyCPU console app. Namespace `youknowcaliber` (50+ files).
* **Packer:** none shipped — the README *recommends* ConfuserEx post-packing
  (README notes 7/26 AV detect the unpacked build).
* **Lineage:** Reborn Stealer 2021 derivative; namespace `youknowcaliber`,
  AES password `Ql9.9e` and salt `o6806642kbM7c5` are byte-identical with the
  RLStealer corpus (Reborn lineage, see §4/§8).
* **Actor:** RU-speaking ("Maded by ChaosInsurgency", `lolz.guru/thanatophobia`,
  Telegram `@chaosinsurgency`; Russian source comments; VimeWorld +
  lolz.guru targeting).
* **Exfil channel:** Discord webhook only — multipart POST with the zipped,
  password-protected log archive (DotNetZip/Ionic.Zip).
* **No builder / no stub binary / no panel** — the whole kit is the stub
  source tree (124 files; 116 hashed in `work/analysis/44caliber/manifest.sha256`).

Key components (sha256 from the analysis manifest; corpus root
`work/x/source-codes/44caliber-main-zip/44CALIBER-main/`):

| Component | Path | sha256 |
|---|---|---|
| Entry point / actor banner | `44CALIBER/Program.cs` | `cb9780fa62b4ec1d5130889fb17324d4c3d4b215ddb450ce19aa33c840baba55` |
| Config constants | `44CALIBER/Config.cs` | `381afac993263991295f147dd3cb6b1e698a9abb2d80d384af0bd1bdbc701d91` |
| AES helper (VimeWorld blob) | `44CALIBER/Helpers/AES.cs` | `d34f5ef320dacc6ef0ee2b0dc1af42d4a306ae3227b00ae96cd869555ad10dd7` |
| Endpoints / temp dir | `44CALIBER/Helpers/Help.cs` | `533964edabe189729079412818c39aeea508126bf2fb186383aa3348a81e20d5` |
| Webhook sender | `44CALIBER/Resources/Discord/DiscordWebhook.cs` | `54d7430e3d044b891d1b5aba744d774edb7fc41d96acb3e1e9ddbb0615dc739d` |
| Vendor libs | `44CALIBER/Resources/DotNetZip/**` (Ionic.Zip) | ~40 files, see manifest |
| README (RU usage) | `README.md` | `f894e69e5c2cb99d433a41f5b6442b7b0e9c7884a61d97c7e1333e078a33ef3d` |

## 2. Kit provenance

Material for this family came from the Ultimate-Stealer-Collection batch as a
single source-code ZIP (`44caliber-main-zip`, GitHub-mirror style layout
`44CALIBER-main/`; upstream repo handle stated in the analysis:
`Khainaaeh/44CALIBER`). No kit-authored YARA, writeup or extractor existed for
it — every deliverable below was re-derived by fresh static analysis of the
source tree (corpus-wide `rg -F` anchor sweeps over all 17k kit files).

Credits found inside the kit: upstream "Reborn Stealer 2021"
(PyluOtBabylu repo); vendor code credits in
`DiscordWebhook.cs:7-8` ("Morgan Skillicorn @MorganSkilly
https://morgan.games/") and DotNetZip/Ionic. The README (RU) gives a 3-step
usage (edit config → compile → pack with ConfuserEx) and solicits XMR
donations. No license text; conventional cracked/leaked-source market
material (TLP:AMBER handling per the suite header).

## 3. Technical analysis

### Config storage — compile-time constants (no builder step)

Every field is a C# constant edited in source; in a compiled build they exist
as plain `#US`-heap string literals reached by `ldstr`, plus the
`youknowcaliber` namespace in `#Strings`:

| Field | Location (source) | Default |
|---|---|---|
| `webhook` | `DiscordWebhook.cs:13` `defaultWebhook` | `""` (operator fills) |
| `user_agent` | `DiscordWebhook.cs:14` | `""` |
| `username` | `DiscordWebhook.cs:15` | `""` |
| `avatar` | `DiscordWebhook.cs:16` | `""` |
| `zip_pass` | `Config.cs:7` | `"44"` |
| `aes_key` | `Config.cs:10` | `"Ql9.9e"` (VimeWorld log secret) |
| `vimeworld_flag` | `Config.cs:5` | `true` |
| `grab_extensions` | `Config.cs:13` | `{".txt"}` |
| `max_filesize` | `Config.cs:19` | `1250000` |
| `geoip_api` | `Help.cs:39` | `https://freegeoip.app/xml/` |
| `vime_api` | `Help.cs:38` | `https://api.vimeworld.ru/user/name/` |

Staging dir is hardcoded: `ExploitDir = <AppData|LocalAppData|ProgramData> + "\44"`
(`Help.cs:31`). The exfiltrated zip's comment is the actor banner
("44 CALIBER STEALER" / "Maded by ChaosInsurgency | lolz.guru/thanatophobia",
`Program.cs:67-70`).

### Crypto chain (victim-side VimeWorld config encryption)

`Helpers/AES.cs` `EncryptStringAES` — plaintext is
`vimeworld config text + "||||" + osuuid` (`VimeWorld.cs:35-36`):

* KDF: `Rfc2898DeriveBytes(password="Ql9.9e", salt=ASCII("o6806642kbM7c5"))`,
  PBKDF2-HMAC-SHA1, **1000 iterations**, 32-byte key.
* Derived key (KDF executed during analysis, hex-exact):
  `9b6476c84b4906ead43408fa427971663b96c4c7d64d8e340d9df057d91bb165`
* Cipher: `RijndaelManaged` defaults = **AES-256-CBC, PKCS7**.
* Blob layout: `[int32 LE IVlen=16][IV 16B][ciphertext]`, then base64.
* Verified round-trip (synthetic plaintext, no shipped binary exists):
  `EAAAAAIBAgMEBQYHCAkKCwwNDg8JH3zL15ak58VSNU59nApPtK2thtWUH+tCbx/B0OfyM6Y+O6RaYPMduUD7JEU5Cfk=`
  → `username:VictimName||||osuuid-8-4-4-4-12`
  (`work/analysis/_w2a/verify_44caliber.py`; shipped test vector
  `work/validations/44caliber_vimeworld_test_vector.txt`).

The log archive itself is ZipCrypto (DotNetZip legacy) with password `"44"`
(`Program.cs:72`). Browser credential crypto is standard and not family
material: Chromium AES-256-GCM v80+ via `BCrypt.dll` (`Chromium/BCrypt.cs`, key
from `Local State` `os_crypt.encrypted_key` after DPAPI) and Firefox
`PK11SDR_Decrypt` via `nss3.dll` (`Helpers/Decryptor.cs:38`).

### Builder ↔ stub coupling

None — the kit is builder-less by design. The "builder" is the operator's
text editor; the analysis-derivated compiled-build vector is that the same
values land unchanged as `#US` literals, which is what the extractor parses.

### Behavior notes

Grabber scope is modest (browsers + `.txt` file grabber ≤ 1.25 MB, VimeWorld
account theft, geo via freegeoip XML). No anti-VM/anti-debug, no persistence,
no clipping, no injection in the analyzed source. Recommended ConfuserEx
packing is an operator-side step, not in the kit.

## 4. YARA suite — `rules/44caliber_suite.yar`

Two rules (suite header: v1.0, 2026-12-15, TLP:AMBER):

| Rule | Weight | Anchors | Condition |
|---|---|---|---|
| `X44caliber_Suite` | 3 | `$a1 "44 CALIBER STEALER"`, `$a2 "ChaosInsurgency"` | PE-guard + either unique anchor |
| `X44caliber_Suite_Support` | 1 | `youknowcaliber`, `api.vimeworld.ru/user/name/`, `Ql9.9e`, `o6806642kbM7c5`, `freegeoip.app/xml/`, XMR wallet | PE-guard + 2 of 6 |

Anchor table (from `work/analysis/44caliber/anchors.json`):

| Anchor | Context | Weight | Exclusivity |
|---|---|---|---|
| `44 CALIBER STEALER` | zip comment banner, `Program.cs:67` | 3 | **family-unique** (0 hits outside corpus) |
| `ChaosInsurgency` | actor banner, `Program.cs:69` | 3 | **family-unique** |
| `youknowcaliber` | C# namespace → `#Strings` | 2 | shared with RLStealer — supporting only |
| `api.vimeworld.ru/user/name/` | `Help.cs:38` VimeAPI | 2 | unique in corpus |
| `Ql9.9e` | `Config.cs:10` AES secret | 2 | shared with RLStealer — supporting only |
| `o6806642kbM7c5` | `AES.cs:10` Rfc2898 salt | 1 | lineage-shared snippet salt — supporting only |
| `freegeoip.app/xml/` | `Help.cs:39` geoip | 1 | generic endpoint — supporting only |
| `48f3gii…LfTe4w` (XMR) | `README.md:36` donation wallet | 2 | unique (IOC, not an identifier) |

**Lineage notes (why the shared anchors never identify alone):** the
namespace/key/salt/geoip quartet is byte-identical with the RLStealer corpus —
both are Reborn Stealer 2021 descendants. They live only in
`X44caliber_Suite_Support` (weight 1) and were deliberately kept out of the
weight-3 identifying rule, per the anchor-verification sweep (corpus-wide
`rg -F`, 0 hits for the unique anchors outside the 44caliber corpus).
Demotion log: no 44caliber anchors were demoted — nothing in
`work/demotion_log.json`, and the v0.3 FP matrix records **zero** fires of
either 44caliber rule on any other family's corpus (and no other family's
rules on the 44caliber corpus). Expected residual FP is only vs. RLStealer
if a packer strips the two unique anchors.

## 5. Extractor — `toolsrc/44caliberextractor`

KillStealers extractor contract: `argv[1]` = sample path; progress lines on
stdout; `44caliber_extractor_output.json` written to the CWD and announced via
`KSEXTRACT:JSONFILE:<path>`; exit 0 = ran to completion (even when
`identified:false`), non-zero only on operational failure.

Input classes (identification gates in `main.go`):

1. **Compiled .NET PE** — must carry CLI metadata; identification requires the
   family-unique anchors (banner / `ChaosInsurgency` / `api.vimeworld.ru`) —
   **never** the lineage-shared constants alone (per §4 weights). Then `#US`
   heap is decoded (UTF-16LE) and fields are pulled: webhook (first string
   matching `https://(canary\.)?discord(app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+`),
   user agent / username / avatar, `Ql9.9e`, `"44"`. An unconfigured build
   (no webhook literal) is reported as variant `unconfigured_build`.
2. **Recovered VimeWorld log blob** — base64 of
   `[int32 LE IVlen][IV][AES-256-CBC PKCS7 CT]`; decrypted with
   PBKDF2-HMAC-SHA1(aes_key, `"o6806642kbM7c5"`, 1000, 32); emits a
   `vimeworld_log` plaintext field.
3. **Kit source drop (.cs text)** — the source-only kit's own artifacts:
   compile-time constants parsed from C# source (`srcVarFields` mapping) plus
   README-style actor handles and the XMR wallet as IOC artifacts.

JSON output shape: `tool, version, input{path,size,sha256}, family,
identified, components[], config{fields…}, iocs{other[]}, artifacts[],
notes` (shared `grabberkit.Report` schema; notes record that key/salt are
lineage-shared and used for victim-side decryption, not identification).
The extractor never executes the sample, does no network, writes only the
CWD JSON artifact.

## 6. IOCs

No shipped binary exists ⇒ no live webhook/token in the kit. Static kit
IOCs:

| IOC | Kind | Source |
|---|---|---|
| `48f3giiLzUxNawqSb46ZWpMMyFFsSpvepQ4dHcVH1wS4jYNteUSom1k1RU4moDERpdF9mDNfZgUzQXrtsZa2ajWA4LfTe4w` | XMR donation wallet (author) | `README.md:36` |
| `lolz.guru/thanatophobia` | actor handle (market forum) | `Program.cs:69`, README |
| `@chaosinsurgency` | actor Telegram | `Program.cs:70`, README |
| `44 CALIBER STEALER` | zip comment of every exfiltrated log | `Program.cs:67` |
| `https://api.vimeworld.ru/user/name/` | target API (RU Minecraft) | `Help.cs:38` |
| `https://freegeoip.app/xml/` | geo endpoint | `Help.cs:39` |
| `\44` staging dir | runtime artifact (`%AppData%|LocalAppData|ProgramData \44`) | `Help.cs:31` |
| ZipCrypto password `44` | log-archive password (default, operator-editable) | `Config.cs:7` |
| Upstream repo `Khainaaeh/44CALIBER` | kit source distribution | analysis README ref |

Config-supplied per build (operator-controlled — do not block-list blanks):
`webhook`, `user_agent`, `username`, `avatar`, `zip_pass`, `aes_key`.

## 7. Validation record

**v1.1.0 (v0.4.2 double-check):** the `api.vimeworld.ru/user/name/`
anchor demoted to the lineage set — the Reborn-adjacent UnixStealer V1
stub ships the identical VimeWorld endpoint and identified by that one
anchor alone. Identification now requires one of the three strong
anchors (zip banner / actor handle / XMR donation wallet); the VimeWorld
endpoint corroborates only.

From `work/validations/44caliber.json` (target
`work/x/source-codes/44caliber-main-zip/44CALIBER-main/44CALIBER/Program.cs`,
the kit source drop — the only material form this family ships):

* **Result:** exit 0, `identified: true`; recovered config keys: `webhook,
  user_agent, username, avatar_url, zip_pass, aes_key, vime_api, geoip_api,
  vimeworld_flag, max_filesize, grab_extension:*, vimeworld_log:plaintext/
  username/os_uuid`; IOC set = XMR wallet + actor handles.
* **Crypto chain:** the VimeWorld AES chain validated against the analysis
  test vector (`validations/44caliber_vimeworld_test_vector.txt` →
  `username:VictimName||||osuuid-8-4-4-4-12`, matching the analysis
  round-trip `verify_44caliber.py`).
* **Negative control:** the abstealer .NET stub was fed to the extractor and
  correctly **not** identified (lineage constants alone do not trigger).
* The extractor builds cleanly (`built: true` in the record); YARA compile
  was clean per the suite header note (anchors byte-verified against the six
  hashed sources; FP cross-checked against the v0.3 FP matrix).

## 8. Limitations & known gaps

1. **No compiled 44caliber PE exists in the corpus** — the primary `#US`
   extraction path (§5.1) is validated only against the source-drop vector
   and the synthetic AES test vector, not against a real shipped build.
   High determinism is expected (plain C# string literals), but that is an
   expectation, not a test.
2. **ConfuserEx-packed builds**: the README explicitly recommends ConfuserEx;
   a packed build needs a string-decryptor stage before `#US` extraction and
   would likely evade both rules and extractor until unpacked.
3. **RLStealer attribution ambiguity:** the RLStealer corpus reuses the same
   key/salt/namespace; the analysis cannot distinguish "fork" vs "shared
   upstream (Reborn)" from static material alone. Identification therefore
   leans entirely on the two unique anchors.
4. **RijndaelManaged key-size assumption** (256-bit default) is a .NET
   default assumption, not directly testable without a runtime — flagged in
   the analysis; it matches the upstream EncryptStringAES snippet the code
   was copied from.
5. Temp dir `\44` and the `.txt`-only grabber default are defaults from the
   shipped source; operator edits change them silently (no versioned
   builder to pin a contract).
