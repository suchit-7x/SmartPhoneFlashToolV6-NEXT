# Changelog

## V1.0 - 2026-12-31

Initial release of **Smart Phone Flash Tool V6 NEXT** (based on SP Flash Tool
v6.2228 source). Built with MSVC 2022 Community x86 + Qt 5.14.2 `msvc2017`
32-bit.

### Features

- Rebranded tool/window/product identity to `Smart Phone Flash Tool V6 NEXT`.
- Automatic live `0xFD` hwcode and `0xE7` SoC ID capture in the same BROM
  session, read-only `0xD1` eFuse reads (`EFUSE_60`/`120`/`130`/`10810`), live
  `final`/`ver2` profile selection, target-specific cert token patch or
  constrained-key mint, and pre-send `0xE0` block with manual-cert instruction
  for unsupported/unreadable targets.
- Cert-file precedence, advanced-only manual `SoC ID` field, and CLI/XML SoC ID
  input.
- `0xE0` rejection code surfacing and classification (`0x7011`, `0x700e`,
  `0x700f`, `0x7014`, `0x7020`, unmapped).
- Persistent BROM/DA connection reuse across operations, in-place BROM-to-DA
  upgrade, `System`/`Fastboot` auto-reboot targets, and manual reboot controls.
- DA HW info now shows `SoC ID` and `Active Slot` (BootControl metadata at
  `misc`/`para` offset `0x800`).
- Penumbra-compatible BootControl parser/CRC32 and `0x820` zero-prefixed payload
  helper, plus `Set Slot A`/`Set Slot B` controls. Slot writes are fail-closed
  (warning, no write) after the DA rejected unsigned `misc` writes with
  `Security deny [misc] Signature(Entity) invalid.` and zeroed the partition.
- Preloader guard uses device-reported USB VID/PID (`0e8d:0003` BROM,
  `0e8d:2000` preloader) plus the wire handshake (`0xA0` -> `5F` vs `READY`;
  `0xFE` -> `FE` vs preloader version). Preloader sessions suppress automatic
  capture, `0xD1` injection, cert mint/use, and `0xE0`.
- Hook state is reset per connection (`beginSession()`); manual-cert sessions
  never inherit automatic gating.
- MSVC 2022 build compatibility fix (`Logger.cpp` `operator== const`).
- Update check on launch queries GitHub Releases
  (`Mndvv/SmartPhoneFlashToolV6-NEXT`) over WinHTTP, ignores drafts and
  pre-releases, compares release tags numerically (`QVersionNumber`-style
  dotted compare), and prompts only for a newer tag.
  `Install & Update` downloads the `.zip` asset, verifies the GitHub `sha256:`
  digest, extracts with `tar.exe`, and applies via a generated `.cmd` applier
  that waits for the running tool to exit, robocopies the staged package over
  the install directory (preserving `option.ini`, `update.ini`, logs), and
  restarts `SPFlashToolV6.exe`. `Remind Me Later` stores the skipped tag in
  `option.ini`; the `Software Update` menu entry clears it.

### Release assets

- `SP_Flash_Tool_V6_NEXT_2026-12-31.zip` - clean 26-file runtime package,
  including the patched `SPFlashToolV6.exe`, stock runtime DLLs, public
  `tokpkg_sub7_final.bin`/`tokpkg_sub7_ver2.bin` templates, and
  `README-V6-NEXT.txt`. No personal certs.
  - Size: 23,169,793 bytes
  - SHA-256: `038693353c6a49e65a46fccbaef5246d3379bc4e860a4cca6a603686279bc72a`
  - `SPFlashToolV6.exe` size: 3,452,416 bytes
  - `SPFlashToolV6.exe` SHA-256: `9f950b1ce62189815a87eff2b617dcec9d6dde8305b383567650ff4e96bfa79b`
  - MD5 is posted in the GitHub Release V1.0 notes and asset digest.

### Updater rebuild (source only, release not republished)

The V1.0 runtime package shipped with the SMB-share updater. The source tree now
carries the GitHub Releases updater, verified to build with the same toolchain
and to run correctly, but the published V1.0 asset zip is unchanged until the
next publish:

- `SPFlashToolV6.exe` size: 3,484,160 bytes
- `SPFlashToolV6.exe` SHA-256: `715f761a7d8cad8a2fab0e13bbc5fe1a0671bb49befdee5cf10a645e5ab08177`
