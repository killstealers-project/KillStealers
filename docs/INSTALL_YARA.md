# Installing YARA correctly — KillStealers engine setup (Windows + Linux)

> docs/INSTALL_YARA.md - v0.2.0 edition
>
> Since v0.2.0 the kit also ships `killstealers doctor`, which verifies the
> engine, tools, rule files and extractor mappings in one command - run it
> right after unzipping and after every tools/ change. The v0.2.0 Windows
> discovery fix also means tools\yara.exe is now found automatically
> (v0.1.0 required the --yara-bin flag on Windows due to an exec-bit check).

```
[!] no YARA engine available: yara binary not found (looked in [tools] and PATH);
    install YARA or pass --yara-bin
```

If you have seen the message above: the kit's `killstealers.exe` build is pure Go
(`CGO_ENABLED=0`), so it does not link YARA — it drives the **yara CLI** as a
subprocess, exactly like it drives `diec`, the unpackers and your family
extractors. At startup it resolves the binary in this order:

| Order | Source | Names tried |
|---|---|---|
| 1 | `--yara-bin <path>` flag | exact path (wins over everything) |
| 2 | the `tools/` directory | `yara`, `yara64`, `yara.exe` |
| 3 | system `PATH` | same names |

v0.1.0 shipped only `tools/yara` (a yara-python shim) for the Linux side and
nothing for Windows, which is why `killstealers.exe Meta.exe.bin` aborted on
your Windows box before any stage ran. This kit now ships a real engine for
both platforms (Option 0 below).

Every option below is verified as of 2026-12-14. Facts that changed recently
and that older tutorials get wrong:

- **GitHub releases carry source code only.** No `yara-4.x-win64.zip` or
  `yara64.exe` is attached to any VirusTotal/YARA release tag (checked
  v4.5.2 through v4.6.0). The "Download Windows binaries" link in the
  official YARA docs points to `releases/latest`, which has no binaries —
  the link is stale, not your fault.
- Chocolatey and Scoop both have a `yara` package, but the YARA authors
  explicitly note: *"The integration with both Scoop and Chocolatey are not
  maintained ... not by the YARA authors."*
- YARA-X (`yr`, the Rust rewrite) is **not** a drop-in replacement: its CLI
  uses different flags and will not answer the pipeline's
  `yara --print-meta --print-namespace RULES TARGET` invocation. Do not put
  YARA-X binaries in `tools/`.

## Option 0 — use the bundled engine (recommended, zero install)

This kit ships a matched pair, both built from `VirusTotal/YARA` git tag
**v4.5.2** with OpenSSL 3.0.16 (so the `hash` and `pe` authenticode parser are
compiled in):

| File | Platform | Notes |
|---|---|---|
| `tools/yara.exe` | Windows x64 | fully static: imports only `KERNEL32.dll`, `msvcrt.dll`, `ADVAPI32.dll` — no DLL setup, single file |
| `tools/yarac.exe` | Windows x64 | rule compiler, for `rules/` syntax checks |
| `tools/yara` | Linux amd64 | needs system `libcrypto.so.3` (OpenSSL 3.x, present on every current distro) |
| `tools/yarac` | Linux amd64 | same, rule compiler |

SHA-256 for each is pinned in `docs/TESTLOG.md`. Compiled-in modules:
`pe`, `elf`, `dotnet`, `hash`, `math`, `time`, `console`, `string`.
Deliberately absent (not used by any shipped rule): `magic`, `cuckoo`,
`dex`, `macho`.

Verify on Windows:

```
C:\...\KillStealers_v0.1.0> tools\yara.exe --version
4.5.2

C:\...\KillStealers_v0.1.0> killstealers.exe sample_tests\Meta.exe.bin
killstealers 0.1.0 - static pipeline (the sample will not be executed)
[i] YARA engine: yara-cli (yara.exe)
...
Family YARA scoring :
  RedMeta          :  14  (rules: META_AES_VAULT_KEYS, ...)
running extractors/RedMetaSuite.exe
```

The same run on Linux (`./dist/killstealers-linux-amd64 Meta.exe.bin`) will
classify as RedMeta and then stop with exit code 4 ("no extractor found")
because your four real extractors are Windows binaries — that is expected
and is covered at the end of `docs/TESTLOG.md`.

## Option 1 — package managers (Windows)

```powershell
# Chocolatey (admin shell) — 4.6.0 as of 2026-12-14; shims yara.exe onto PATH
choco install yara -y

# Scoop (user shell) — main bucket currently carries 4.3.0-2120 (lags behind)
scoop install yara

# vcpkg (classic mode) — 4.6.0, built from source locally, hash module included
vcpkg install yara:x64-windows
```

Whichever you use, either let the shim land on `PATH` (the pipeline finds
`yara.exe` there), or copy the binary into `tools/` so the kit is
self-contained. With vcpkg the binary ends up inside
`<vcpkg root>\installed\x64-windows\` — `dir /s /b yara.exe` there and
copy or `--yara-bin` it.

To pin the engine explicitly regardless of PATH:

```
killstealers.exe --yara-bin C:\ProgramData\chocolatey\bin\yara.exe Meta.exe.bin
```

## Option 2 — build YARA from source (the only truly "official" binary)

Windows, inside the **MSYS2 MinGW64** shell (`C:\msys64\mingw64.exe`):

```bash
pacman -S --needed git make mingw-w64-x86_64-gcc mingw-w64-x86_64-libtool \
                    mingw-w64-x86_64-automake mingw-w64-x86_64-autoconf \
                    mingw-w64-x86_64-openssl mingw-w64-x86_64-pkgconf
git clone https://github.com/VirusTotal/yara && cd yara && git checkout v4.5.2
./bootstrap.sh
./configure --disable-magic --disable-shared --enable-static
make -j8
# -> yara.exe and yarac.exe in the build root; copy them into the kit's tools/
```

Linux:

```bash
sudo apt-get install -y automake libtool make gcc pkg-config libssl-dev
git clone https://github.com/VirusTotal/yara && cd yara && git checkout v4.5.2
./bootstrap.sh
./configure --disable-magic
make -j$(nproc) && sudo make install     # yara + yarac + libyara
```

(`magic` needs libmagic/file, which no shipped rule uses — disable it or add
`libmagic-dev` and drop the flag. `flex`/`bison` are not required: the
generated `lexer.c`/`grammar.c` ship in the tree. If a fresh `git clone`
triggers a `yacc: command not found`, the checkout timestamps made make think
`grammar.c` is stale — `touch` the `.c` files newer than their `.y/.l` files,
exactly as hit during this build.)

Distro packages are fine too: `apt install yara`, `dnf install yara`,
`pacman -S yara` — versions vary by release; anything 4.2+ parses every rule
in this kit (verified against 4.5.2).

## Option 3 — embed libyara in killstealers itself (no external binary at all)

```bash
sudo apt-get install -y libyara-dev pkg-config
go build -tags libyara -trimpath -ldflags "-s -w" .
# startup line becomes: [i] YARA engine: libyara 4.x.x (in-process)
```

Rules then compile in-process; there is nothing to discover in `tools/` or
PATH. Keep this a native (on-target) build — cross-compiling the CGo engine
is not worth it when the CLI fallback exists. `.github/workflows/ci.yml` runs
the whole test suite in both modes (`go test ./...` and
`go test -tags libyara ./...`).

## The engine contract (for when you write your own tools)

- Invoked as: `yara --print-meta --print-namespace RULES_FILE TARGET`
- One rule file per invocation; 30 s timeout per file; argument-vector
  execution, never a shell.
- Output line shape: `default:RuleName [family="X",weight =5] target` —
  stdout is the source of truth; some builds exit 1 on "no match", which the
  parser tolerates.
- Exit codes from killstealers: 0 ok, 1 error (engine failure is one), 2
  unclassified, 3 tie, 4 extractor missing.

## Appendix A — how the bundled tools/yara.exe was built (reproducible)

From the VirusTotal source at tag `v4.5.2`, cross-compiled on Debian trixie
with Debian's own mingw-w64 packages (no third-party binaries involved):

```
binutils-mingw-w64-x86-64 2.47, gcc-mingw-w64-x86-64-posix 16.2.0,
mingw-w64-{common,x86-64-dev} 14.0.0, OpenSSL 3.0.16 (built for mingw64,
static, no-asm), libtool 2.5.4

./Configure mingw64 --cross-compile-prefix=x86_64-w64-mingw32- no-shared \
            no-tests no-asm --prefix=$PWD/openssl-win      # OpenSSL
./configure --host=x86_64-w64-mingw32 --disable-magic --disable-shared \
            --enable-static CPPFLAGS=-I.../openssl-win/include \
            LDFLAGS="-L.../openssl-win/lib64 -static"      # YARA
x86_64-w64-mingw32-strip yara.exe yarac.exe
```

## Appendix B — security notes

- Only take YARA from the official VirusTotal repo, your distro, or the
  package managers above. Never run a prebuilt `yara.exe` from a forum post
  or a "mirror" site — the binary executes on every sample you own.
- Pin and compare SHA-256 (see `docs/TESTLOG.md`) after every kit update.
- Remember the sample-safety model: the engine receives your sample's *path*
  as an argument — the pipeline never executes the sample, and neither does
  YARA (it only reads bytes).
