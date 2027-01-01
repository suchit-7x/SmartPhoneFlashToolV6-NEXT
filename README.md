# Smart Phone Flash Tool V6 NEXT

Identity: Smart Phone Flash Tool V6 NEXT
Version: V1.0
Build date: 2026-12-31
Maintainer: AstarkMnd

Patched SP Flash Tool v6.2228 source tree focused on MTK BROM/DA workflows:
automatic live SoC-ID capture and target-specific cert handling (BROM only),
persistent BROM/DA connections, System/Fastboot reboot controls, DA HW info
with SoC ID and active boot slot, and protocol-based preloader detection.

## Features

- Automatic live `0xFD` hwcode and `0xE7` SoC ID capture inside the same BROM
  session (`BromSocIdHook`), read-only `0xD1` eFuse reads
  (`EFUSE_60`/`120`/`130`/`10810`), live `final`/`ver2` profile selection,
  target-specific token patch or constrained-key cert mint, and pre-send `0xE0`
  block with manual-cert instruction when the target cannot be handled.
- Automatic cert minting/use/capture is BROM-only. Preloader sessions are
  detected from the device-reported USB VID/PID (`0e8d:0003` BROM,
  `0e8d:2000` preloader) plus the wire handshake (`0xA0` -> `5F` BROM vs
  `READY`/`0x52` preloader; `0xFE` -> `FE` BROM vs preloader version `03`).
  No cert is minted or used on a preloader.
- `0xE0` rejection codes are parsed and classified (`0x7011`, `0x700e`,
  `0x700f`, `0x7014`, `0x7020`, unmapped). `0xE0` remains one-shot per BROM
  session; replug after any rejection.
- Persistent BROM/DA connection reuse across operations (unless `Auto Reboot` is
  selected), in-place BROM-to-DA upgrade, `System`/`Fastboot` auto-reboot targets
  and manual reboot controls (`REBOOT IMMEDIATE`, Fastboot boot mode then
  reboot).
- DA HW info shows `SoC ID` and `Active Slot`. `Set Slot A`/`Set Slot B` are
  implemented with penumbra-compatible BootControl parsing/CRC32 but are
  **fail-closed**: the raw unsigned `misc`/`para` write is rejected by this DA
  with `Security deny [misc] Signature(Entity) invalid.` after zeroing the
  partition, so the UI now warns and sends no write. Use the OS/fastboot slot
  switch until an authenticated DA write path exists.
- Manual cert file or manual SoC ID override still works via Security Mode
  (`Ctrl+Alt+S`), hidden advanced SoC ID field (`Ctrl+Alt+V`), CLI, and XML;
  cert-file and manual overrides take precedence as documented in the patches.
- Update check on launch: queries GitHub Releases for
  `Mndvv/SmartPhoneFlashToolV6-NEXT`, ignores drafts and pre-releases, compares
  the release tag numerically against the installed tag, and prompts only when a
  newer release exists. `Install & Update` downloads the `.zip` asset over
  WinHTTP, verifies its `sha256:` digest, extracts it, and replaces the install
  in place (keeping `option.ini`/`update.ini`/logs), then restarts the tool.
  `Remind Me Later` records the skipped tag in `option.ini`; the
  `Software Update` menu entry clears it.

## Repository contents

- Patched v6.2228 application source (`Cmd`, `Conn`, `UI`, `XML`, ...).
- `patches/`: additive source patches against stock SP Flash Tool v6.2228.
- `LICENSE`: GNU Affero General Public License v3.0.
- `CHANGELOG.md`: V1.0 feature changelog.

The proprietary runtime components (`flash.dll`, `imageChecker.dll`,
`SLA_Challenge.dll`, Qt runtime DLLs, and the public `tokpkg_sub7_*.bin`
templates) and build tools are not committed in this source repository. The
release zip attached to GitHub Releases contains the clean runtime package and is
the ready-to-run artifact. No personal owner cert is included in the source repo
or the release zip.

The bundled `SP_V6_Updater.exe` is not used by the update flow: its argument
contract is undocumented, and its packaged Python runtime is unverified. The tool
applies downloads itself (WinHTTP fetch, SHA-256 check, `tar.exe` extraction,
then a generated `.cmd` applier that waits for exit and robocopies the staged
package over the install directory). `SP_V6_Updater.exe` stays in the package
only because the vendor runtime ships it; deleting it is safe.

## Build

Tested on 2026-12-31 with MSVC 2022 Community x86 (`14.44.35207`) and Qt 5.14.2
`msvc2017` 32-bit:

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat"
cd /d <source-root>
if not exist _build_release mkdir _build_release
cd /d _build_release
"C:\Qt\Qt5.14.2\5.14.2\msvc2017\bin\qmake.exe" ..\SPFlashToolV6.pro -r -spec win32-msvc "CONFIG+=release"
nmake /NOLOGO
```

Tested on Linux `x86_64` (Ubuntu 22.04, g++, Qt 5.15.3) with `qt5-qmake`,
`qtbase5-dev`, `libqt5serialport5-dev`, and `libqt5xmlpatterns5-dev`:

```sh
sh make.sh release
```

On Linux, place `libflash.1.0.0.so`, `libimagechecker.1.0.0.so`,
`libsla_challenge.so`, `tokpkg_sub7_*.bin`, `option.ini`, and the XML/XSD/udev
files in `Libs/`. Runtime target key minting loads `libcrypto.so.3` /
`libcrypto.so`.

The build requires the stock v6.2228 `Libs/` vendor libraries and import
libraries (`flash`, `imageChecker`, `SLA_Challenge`). Obtain them from the
original SP Flash Tool v6.2228 distribution; they are not part of this
repository. The MSVC 2022 `Logger.cpp` `operator== const` fix is already applied
in this tree and available as a patch in `patches/`.

## Usage safety

- Start validation with a read-only operation and a fresh BROM session.
- `0xE0` is one-shot per BROM session: replug before the next attempt after any
  `0xE0` rejection.
- Do not repeat the raw `misc`/`para` slot write. Slot controls are disabled
  fail-closed after the DA rejection described above.
- Do not bundle or publish personal certs. Leave `Certification File` empty for
  automatic BROM mode.

## License

This project is licensed under the GNU Affero General Public License v3.0
(AGPL-3.0-or-later). See `LICENSE`.

Copyright (C) 2026 AstarkMnd.

Upstream SP Flash Tool v6.2228 components and vendor runtime libraries remain
subject to their original vendor terms; only the project additions and patches
in this repository are authored for this project. The release zip includes the
stock runtime files needed to run the patched executable and is provided under
the same project terms to the extent permitted by the underlying vendor
licenses.
