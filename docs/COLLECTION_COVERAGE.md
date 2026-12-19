# COLLECTION_COVERAGE — Ultimate-Stealer-Collection inventory (v0.3.0)

Source pulled 2026-12-15: `https://github.com/worobe58-bot/Ultimate-Stealer-Collection`
(1.8 GB clone, 141 password-protected archives, password `infected`,
17k extracted files: ~800 PE binaries and ~7.5k source files). This
document records what shipped in each family, what KillStealers did with
it, and what remains queued. Per-family deep dives: `docs/families/*.md`.

## Totals

| | |
|---|---|
| Collection archives inventoried & extracted | 141 / 141 (zero failures) |
| Family groups analyzed (100% static) | 98 |
| New family extractors shipped | 94 (107 binaries total incl. v0.2.0) |
| New YARA suites shipped | 98 files (113 rule files total) |
| Family reference docs | 102 |
| Confidence of the analysis corpus | 73 HIGH / 23 MEDIUM / 2 LOW |

## Coverage table

Language archetypes: .NET (#US-heap placeholders, `ENCRYPTED:` AES
chains, managed-resource injection), Python/PyInstaller (CArchive
layered AES-GCM stubs, pyc config dicts), native (fixed-offset slots,
RC4/XOR tables, crypter DLLs), Go (rodata literals), Electron (asar JS
string-arrays). Every family below has: analysis report + anchor set
(`work/analysis/`), YARA suite (`rules/`), extractor
(`toolsrc/`+`extractors/`, except the three documented exceptions),
reference doc (`docs/families/`).

| Family (doc) | Language | Kit components | Confidence |
|---|---|---|---|
| [44Caliber](families/44Caliber.md) | .NET | builder+stub | HIGH |
| [Abstealer](families/Abstealer.md) | VB.NET | stub | HIGH |
| [AmnesiaStealer](families/Amnesiastealer.md) | Python | GUI builder+stub (bundles Blank-Grabber components) | HIGH |
| [Antarctida](families/Antarctida.md) | .NET x86 | builder+stub+source | HIGH |
| [AstralStealer](families/AstralStealer.md) | Python | builder+stub | HIGH |
| [Azorult](families/Azorult.md) | native x86 | panel+builder (stub absent) | MEDIUM |
| [BerserkGrabber](families/BerserkGrabber.md) | Python | source | HIGH |
| [BhStealer](families/BhStealer.md) | native x64 | source+exe | HIGH |
| [BlackcapGrabber](families/BlackcapGrabber.md) | Python | builder source | MEDIUM |
| [BlackguardStealer](families/BlackguardStealer.md) | .NET | builder+stub | HIGH |
| [BlackStealer](families/BlackStealer.md) | VB.NET | stub template | HIGH |
| [Blankgrabber](families/Blankgrabber.md) | Python/PyInstaller | full kit (layered AES-GCM stub) | HIGH |
| [BlitzedStealer](families/BlitzedStealer.md) | .NET | V1–V13 builders+stub | MEDIUM |
| [Bloodystealer](families/Bloodystealer.md) | .NET | stub source (Agile.NET obf) | HIGH |
| [BlxStealer](families/BlxStealer.md) | Nuitka | stub+server | HIGH |
| [Bytetools](families/Bytetools.md) | .NET | builder+RaidAPI patcher | MEDIUM |
| [CollectorStealer](families/CollectorStealer.md) | .NET | builder+panel | MEDIUM |
| [CripStealer](families/CripStealer.md) | .NET 9 | Roslyn builder+templates | HIGH |
| [Cstealer](families/Cstealer.md) | Python | builder+stub source | MEDIUM |
| [Cyberstealer](families/Cyberstealer.md) | C# | stub source | HIGH |
| [Darkstealer](families/Darkstealer.md) | Python/PyArmor | builder | LOW |
| [DedsecStealer](families/DedsecStealer.md) | JS/pkg | layered stub | HIGH |
| [DestinyStealer](families/DestinyStealer.md) | .NET | builder+stub source | HIGH |
| [DoofiStealer](families/DoofiStealer.md) | Python/PyInstaller | builder | MEDIUM |
| [Empyrean](families/Empyrean.md) | Python | builder+stub | HIGH |
| [EvilStealer](families/EvilStealer.md) | Electron | app.asar kit | HIGH |
| [Grabberbuilder](families/Grabberbuilder.md) | .NET | builder+stub | HIGH |
| [GremlinStealer](families/GremlinStealer.md) | native | Mars-lineage builder | MEDIUM |
| [HannibalStealer](families/HannibalStealer.md) | .NET | decompiled source | HIGH |
| [HawkishEyes](families/HawkishEyes.md) | Python | builder+stub | HIGH |
| [HazardV2](families/HazardV2.md) | Python | builder+stub | HIGH |
| [IntelixStealer](families/IntelixStealer.md) | .NET | builder+stub | HIGH |
| [Intersel](families/Intersel.md) | .NET | builder+client | HIGH |
| [ItroublveTsc](families/ItroublveTsc.md) | .NET | V5/V6 builders+dropper | HIGH |
| [KayzoGrabber](families/KayzoGrabber.md) | Python/PyInstaller | 3-layer builder | HIGH |
| [Kematianc2](families/Kematianc2.md) | Go | agent+panel | HIGH |
| [KievStealer](families/KievStealer.md) | .NET | builder+patcher | HIGH |
| [KnightStealer](families/KnightStealer.md) | Go/garble | agent+config | HIGH |
| [KryStealer](families/KryStealer.md) | Python | stub source | HIGH |
| [KrysaMini](families/KrysaMini.md) | Rust | stub+source | HIGH |
| [Kudeta](families/Kudeta.md) / [KudetaTokenGrabber](families/KudetaTokenGrabber.md) | .NET CodeDOM | builder+template | HIGH |
| [LegionStealer](families/LegionStealer.md) | .NET | builder+stub+dropper | HIGH |
| [LunaGrabber](families/LunaGrabber.md) | Python | builder+stub | HIGH |
| [LunarStealer](families/LunarStealer.md) | .NET/SkidFuscator | builder | MEDIUM |
| [MarsStealer](families/MarsStealer.md) | native | v3/v6/v8 stubs+menu | HIGH |
| [MeltStealer](families/MeltStealer.md) | .NET (StormKitty fork) | builder+stub | HIGH |
| [Mercurial](families/Mercurial.md) | .NET (NightfallGT) | builder | HIGH |
| [MuckStealer](families/MuckStealer.md) | Python | stub source+droplets | HIGH |
| [NecroStealer](families/NecroStealer.md) | native | web panel kit | HIGH |
| [NullpointStealer](families/NullpointStealer.md) | .NET | builder+stub | HIGH |
| [OrkStealer](families/OrkStealer.md) | Delphi/Lazarus | builder (stub remote) | MEDIUM |
| [OxilStealer](families/OxilStealer.md) | Go | source | HIGH |
| [PentagonStealer](families/PentagonStealer.md) | Python | builder+stub | HIGH |
| [PeredozStealer](families/PeredozStealer.md) | .NET | builder+stub | MEDIUM |
| [Phemedrone](families/Phemedrone.md) | .NET | stub source | HIGH |
| [Piratestealer](families/Piratestealer.md) | .NET | stub+builder | HIGH |
| [Pony](families/Pony.md) | native | 1.9+2.2 builders+panel | HIGH |
| [Poulight](families/Poulight.md) | .NET | stub+builder | HIGH |
| [Predator](families/Predator.md) | .NET | builder+stub | MEDIUM |
| [Pryntstealer](families/Pryntstealer.md) | .NET (StormKitty fork) | stub source | HIGH |
| [RabbitStealer](families/RabbitStealer.md) | native | stub (ChaCha20) | HIGH |
| [RageStealer](families/RageStealer.md) | .NET | TCP plugin source | HIGH |
| [RahidStealer](families/RahidStealer.md) | .NET | stub+patcher (Umbral lineage) | HIGH |
| [RdpStealer](families/RdpStealer.md) | .NET | dropper+stub | HIGH |
| [Rlstealer](families/Rlstealer.md) | .NET | stub source (ENCRYPTED:) | HIGH |
| [RoseStealer](families/RoseStealer.md) | Python | builder+stub | HIGH |
| [Salsastealer](families/Salsastealer.md) | C# | Sheet RAT plugin | HIGH |
| [Santastealer](families/Santastealer.md) | .NET | stub+builder | HIGH |
| [SentinelStealer](families/SentinelStealer.md) | .NET | stub+COM elevator | HIGH |
| [Shadowsniff](families/Shadowsniff.md) | Rust | source | HIGH |
| [Sircookie](families/Sircookie.md) | .NET | builder (CodeDom) | HIGH |
| [Sirkeira](families/Sirkeira.md) | Python | stub+builder | HIGH |
| [Skuld](families/Skuld.md) | Go | stub source | HIGH |
| [SoranStealer](families/SoranStealer.md) | Python/PyInstaller 6.x | builder | HIGH |
| [Sryxen](families/Sryxen.md) | C++ | source (ObfusHeader) | HIGH |
| [Stealerium](families/Stealerium.md) | .NET | V1+V2 source | HIGH |
| [SvcStealer](families/SvcStealer.md) | native | builder+stub | HIGH |
| [Tonyac2](families/Tonyac2.md) | Python | panel+agent | HIGH |
| [TornadoStealer](families/TornadoStealer.md) | Python (Blank lineage) | kit+rebrand bundle | HIGH |
| [Toxsteal](families/Toxsteal.md) | .NET (Stealerv37) | built stub+builder | HIGH |
| [UmbralStealer](families/UmbralStealer.md) | .NET (Blank-c) | template+builder | HIGH |
| [VareStealer](families/VareStealer.md) | Electron | app.asar+injection | HIGH |
| [ViroStealer](families/ViroStealer.md) | Python | layered stub kit | HIGH |
| [Visage](families/Visage.md) | Go | client+panel | HIGH |
| [VulturiStealer](families/VulturiStealer.md) | native | builder+stub | MEDIUM |
| [WalletStealer](families/WalletStealer.md) | native C++ | source+stub | HIGH |
| [WhiteSnake](families/WhiteSnake.md) | .NET | stub+.wsr chain | HIGH |
| [WorldwindStealer](families/WorldwindStealer.md) | .NET | v0.3+v3.1.1 kits | MEDIUM |
| [XfileStealer](families/XfileStealer.md) | .NET/SmartAssembly | builder (lunar-lineage) | MEDIUM |
| [Xillenstealer](families/XillenStealer.md) | Python | builder+stub | HIGH |
| [Xorium](families/Xorium.md) | .NET (Stealerv37 fork) | stub+builder | HIGH |
| [ZeroTrace](families/ZeroTrace.md) | .NET (Nullpoint lineage) | v5+v11 kits | HIGH |
| [ZtraceWeb](families/ZtraceWeb.md) | Go | web stealer+panel | HIGH |

## Documented exceptions (no extractor, by design)

| Family | Reason |
|---|---|
| DraculaStealer | Recovery1 plugin of a RAT; its C2 socket + TLS client cert live in the *absent parent client* — nothing static to extract from the plugin alone. YARA coverage + doc only. |
| FleshStealer | **Not a stealer.** Confirmed mislabeled BIBORAN-Cryptor prankware/locker: no network API usage at all, no config, no exfil channel (analysis: "zero network APIs"). YARA coverage + doc only. |
| PrysmaxStealer | Ad-only repository (3 files); no code shipped. YARA coverage + doc only. |

## Already covered in v0.2.0 (collection re-detection)

The collection also contains the kits behind the v0.2.0 families
(Penumbra, Phantom, Raven, RedLine/Meta v20.2 + v30 + Meta, Titan, Unix
V1/V2, Octalyn + OctalynTelegram, Void-side material). They were not
re-implemented; the v0.2.0 suites re-detect them in the corpus, which
served as the independent regression proof in the v0.3 FP matrix.

## Queued / not analyzable

Kits in the repo whose material is empty, panel-only or stub-absent were
recorded in the per-family analysis reports (e.g. Ork ships no stub1.dat
payload; Vulturi's gate is AES-GCM-obfuscated beyond static recovery —
documented honestly in each doc §8). No kit was left unanalyzed.

## v0.3.1 addition (outside the collection)

**Meduza Stealer** was added in v0.3.1 from *outside* the
Ultimate-Stealer-Collection: material = the Th3Tr1ckst3r/MeduzaResearch
repo's real sample suite (10 sha256-named samples; 6 native builds, a UPX
form, an NSIS stager, a VB.NET crypter, one off-family artifact) plus IOC
blocklists. Extractor `extractors/MeduzaStealer`, suite
`rules/meduzastealer_suite.yar`, reference `docs/families/MeduzaStealer.md`
(the movabs-XOR config chain is statically reversed; recovered C2s sit in
the blocklist's own operator ranges). Not counted in the tables above.

## v0.3.4 addition (outside the collection)

**Agent Tesla** and **FormBook/XLoader** were added in v0.3.4 from
*outside* the Ultimate-Stealer-Collection: material = the theZoo
`Win32.AgentTesla` corpus build + original-source WebPanel (AgentTesla),
and the jstrosch/malware-samples 2020 installer + 2022-12 ConfuserEx
dropper chain (formbook.bin → cleaned → dropped native core envelope)
plus the darama22/Cybersight-Security VB6 loader (FormBook/XLoader).
Extractors `extractors/AgentTesla` and `extractors/FormBookXLoader`,
suites `rules/agenttesla_suite.yar` and `rules/formbookxloader_suite.yar`,
references `docs/families/AgentTesla.md` and
`docs/families/FormBookXLoader.md`, validation records
`work/validations/agenttesla-thezoo.json` and
`work/validations/formbookxloader-chain.json` (committed this round).
Not counted in the tables above.
