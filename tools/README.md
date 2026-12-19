# The `tools/` directory — what belongs here

KillStealers looks here first for every external binary it drives.
Run `killstealers doctor` after any change in this directory; it reports
what was discovered, from where, and whether every configured mapping
resolves.

## Shipped with the kit (do not remove)

| File | What it is |
|---|---|
| `yara.exe` / `yara` | YARA 4.5.2 CLI engine (Windows x64 / Linux amd64), built from `VirusTotal/YARA` tag v4.5.2. The pipeline's stage 3/5 scanner. **Required** - without it the run aborts. |
| `yarac.exe` / `yarac` | YARA rule compiler, used by `killstealers doctor`'s compile check. |
| `CE2-Unpacker.exe` / `CE2-Unpacker` | **Stub** ConfuserEx2 unpacker (v0.1.0 placeholder contract demo). Replace with a real static CE2 unpacker when you have one; see `EXTRACTOR_SPEC.md` §2. |
| `UPX-Unpacker.exe` / `UPX-Unpacker` | **Stub** UPX unpacker, same story. |

SHA-256 pins (v0.2.0):

```
522f99be052e70abaf30f98cf70e058a408074a37b31bc7b6459c267ebd40b6a  yara.exe
a270f529c55eec5dc9581f499c387fe36321ab5c5ad7c180455447ad2954f3cf  yarac.exe
d94954862b195c26ddea7768534d844e6b3e871ec9be57e9586bb713c5b9defd  yara
680e675503e78bca17821ca03aa2f790e560ccd87614eabd4c38fb454da6f32f  yarac
```

The Windows `yara.exe` is fully static (imports only `KERNEL32.dll`,
`msvcrt.dll`, `ADVAPI32.dll`, `WS2_32.dll`, `oleaut32.dll`, `wsock32.dll`),
so it runs from any directory with no DLL setup. Compiled-in modules:
`pe`, `elf`, `dotnet`, `hash`, `math`, `time`, `string`, `console`.

## Add these yourself

### Detect-It-Easy (optional but recommended - stage 2)

Drop the DIE console build into this directory so the tree looks like:

```
tools/
  diec.exe                      (Windows)  or  diec        (Linux)
  db/                           (DIE signature database, a.k.a. die.dbase)
```

- Get it from https://github.com/horsicq/DIE-engine/releases (the
  `die_win64_portable` zip contains `diec.exe`; keep the `db/` folder
  next to the binary - DIE resolves its database relative to the exe).
- The pipeline invokes `diec -j <sample>` (JSON mode), falls back to
  `diec <sample>` on old versions, streams the output verbatim with a
  30 s timeout, and continues gracefully when it is missing.
- On Linux mark it executable: `chmod +x tools/diec`. On Windows just
  unzip - the v0.2.0 discovery accepts any regular file here (no exec
  bit exists on NTFS; v0.1.0 wrongly required one, which is why manual
  `--die-bin` flags were needed).

### Real unpackers (optional - stage 4)

Map them in `config/unpackers.json` (rule name -> tool + args template),
then drop the binary here. Two mappings are pre-wired for the shipped
stub names (`CE2-Unpacker`, `UPX-Unpacker`); one shipped mapping
(`DotNetReactor -> tools/NetReactorSlayer.exe`) intentionally has no
binary yet - `killstealers doctor` flags it `[tool MISSING]` until you
add one. See `EXTRACTOR_SPEC.md` for the `{input}` / `{output_dir}`
placeholder and `KSUNPACK:OUTPUT:` marker contracts.

## Family extractors do NOT go here

Family extractors live in `extractors/` (`extractors/<Family>.exe`,
dispatched by stage 6 per `config/families.json`). The v0.2.0 kit ships
real static extractors for all covered families; sources are in
`toolsrc/<family>extractor/`.

## Discovery order (v0.2.0)

For `yara` and `diec` the pipeline tries, in order:

1. the explicit `--yara-bin` / `--die-bin` flag value (trusted as-is);
2. this directory (any regular file matching `yara`/`yara.exe`/`yara64`,
   `diec`/`diec.exe`);
3. the system `PATH`.

Default directories (`rules/`, `tools/`, `extractors/`, `config/`)
resolve next to `killstealers.exe` first, then in the working directory -
so the kit works no matter where you invoke it from. On Unix, binaries
discovered via (2) must carry the exec bit; on Windows every regular
file is a candidate.
