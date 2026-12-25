# Root Toolkit App

A desktop-first companion application for inspecting Android devices you own or
are authorized to service, collecting read-only build metadata, exporting a
diagnostic report, and matching the device against the repository's documented
tool database through the Finder.

## Project status

**Desktop v0.4.0 — read-only diagnostics, offline matching, partition export, audit
log.** The desktop app does not root devices, execute exploits, or write to them.
It discovers boot-related partitions from `/dev/block/by-name`, summarizes security
posture (SELinux, verified boot, bootloader lock), matches the device offline
against the Finder dataset, can stream a user-confirmed read-only partition image
via `adb exec-out dd` (SHA-256 + metadata), and optionally appends privacy-safe
audit events (hashed serial only).

The Android companion (v0.8.0) also ships a descriptive catalog of the 14
documented tools, sorted by whether they run fully on-device, partially
(port/app exists while the official chain needs ADB), or only with a PC. The
catalog itself bundles no exploit code and links to upstream repositories and
this repo's docs. Both the Android companion and the desktop GUI use a Hebrew,
right-to-left interface. On top of the catalog, the app can run **mtk-su** on compatible
MediaTek devices to get temporary root and execute commands in that shell; the
binary is fetched at runtime, or staged into the APK by an opt-in
`-PbundleMtkSu=true` build for offline devices. It can also drive **unisoc-su**
on compatible Unisoc devices (Android 13 or older): it checks compatibility,
opens EngineerMode (explicit main activity, its launcher intent, or the copied
`am start` command over ADB/shell) or its dialer code, connects to the EngineerMode reverse
shell on `127.0.0.1:1234`, runs the pinned upstream `unisoc-su.sh` (verified by
SHA-256) and forwards commands to the `cli-pie` cmd_services root client. The
EngineerMode preparation steps stay manual. Its **GhostLock (CVE-2026-43499)**
section performs read-only kernel/Exynos/`CONFIG_FUTEX_PI` triage and can open
the canonical installed LSPrivilege app (`org.lsposed.lsprivilege`). The
default build bundles or downloads no GhostLock exploit, and no verified Exynos
port exists in the docs for Android 11. A separate opt-in build
(`-PbundleGhostLockFork=true`) stages a checksum-pinned, unverified community
Android 11 fork APK (`com.ghostlock.app`, arm64-v8a, `minSdk = 30`) and can hand
it to Android's package installer after an explicit in-app warning and the
system confirmation screen; it cannot install silently and never runs the fork
or exploit automatically. A second opt-in flag (`-PbundleKernelSuManager=true`)
stages the checksum-pinned BakaSU `v1.0.0` manager APK from `Baka-SU/BakaSU`
(`com.resukisu.resukisu`, arm64-v8a, `minSdk = 26`, GPL-3.0), the KernelSU-family
manager whose `libksud.so` the fork looks for, and offers an **התקנת BakaSU**
button with the same warning and system-installer flow. Installing BakaSU alone
does not grant root or load KernelSU, and neither the fork nor BakaSU has a
verified Exynos/Android 11 profile or KMI. The module runs from Android 4.2
(API 17) and falls back to explicit `unknown` values for build fields that
older releases do not expose.

## Initial goals

- [x] Detect attached devices through ADB.
- [x] Collect model, manufacturer, Android release, build fingerprint, ABI, SoC,
      security patch, and kernel version.
- [x] Export a versioned JSON diagnostic report.
- [x] Hand the metadata to the Finder with a documented deep link.
- [x] Identify available boot-related partitions without modifying them.
- [x] Report read-only security posture (SELinux mode, verified boot state,
      bootloader lock flag, AVB version) and device intelligence (dynamic
      partitions, Virtual A/B, current slot, Treble).
- [ ] Export a boot image only through an explicitly selected, supported,
      read-only method, with verified metadata and hashes.
- [ ] Match reports against a bundled copy of the tool database (today the
      matching happens in the browser Finder).
- [ ] Require clear user confirmation before any operation that writes to a device.

## Safety and reliability

- Never run an exploit just because a model recommends it.
- Never write to boot, vendor_boot, vbmeta, or other partitions without explicit
  user confirmation and a verified recovery plan.
- Prefer documented, device-owner-authorized procedures and read-only diagnostics.
- Keep tool binaries versioned, checksummed, and accompanied by license and
  provenance information.
- Show compatibility confidence and known risks; do not claim a method works
  without evidence.
- Do not guess: unknown properties stay empty and are reported as unknown.
- The on-device catalog is metadata only and never launches a tool by an
  unverified package name. The only exception outside the catalog is the
  separately disclosed GhostLock fork package (`com.ghostlock.app`) and the
  BakaSU manager package (`com.resukisu.resukisu`, when installed by the user),
  which the user may open only after installing them. On Android the app runs only
  components it fetches from pinned upstream sources and checks by SHA-256:
  the `mtk-su` binary (fetched on demand or staged by the opt-in offline build)
  and the `unisoc-su.sh` script (fetched on demand). Neither is committed to
  the repository, and nothing runs without the user pressing a button. The
  default GhostLock section runs no payload at all and only reads build/kernel
  facts or opens the canonical LSPrivilege package (`org.lsposed.lsprivilege`)
  when it is already installed. Its opt-in fork build hands the pinned fork APK
  to Android's package installer and never loads or runs it itself; an ordinary
  app cannot bypass the OS confirmation screen. The same opt-in build can also
  bundle and hand off the pinned BakaSU manager APK (`com.resukisu.resukisu`);
  installing that manager alone grants no root, and BakaSU's bundled late-load
  KMIs and the fork's built-in profiles do not cover Android 11 or Exynos.

## Actual layout

```
app/
  README.md
  desktop/                 # Python 3.11+ / PySide6 control center
    main.py                # ADB inspection, partitions, security, JSON report, Finder, CLI
    requirements.txt
    tests/                 # 85 pure unit tests (no ADB, no PySide6)
  android/                 # Java companion: build info + on-device tool catalog
    settings.gradle.kts
    build.gradle.kts
    app/
      build.gradle.kts
      src/main/AndroidManifest.xml
      src/main/assets/tools.json   # 14 documented tools, metadata only
      src/main/java/org/nobootloader/roottoolkit/
        MainActivity.java          # diagnostics, catalog, MTK-SU, Unisoc-SU and GhostLock sections
        Device.java                # ABI fallback + MediaTek/Unisoc detection
        Shell.java                 # process runner with a timeout
        RootDetector.java          # existing root manager detection
        GhostLock.java             # read-only CVE-2026-43499 triage + fork metadata/warning
        ApkInstaller.java          # hands the opt-in bundled fork APK to PackageInstaller
        ApkInstallReceiver.java    # explicit installer-result receiver (not exported)
        MtkSuProvider.java         # pinned mtk-su archive download / offline asset
        MtkSuRunner.java           # mtk-su compatibility and -c runner
        UnisocSuRunner.java        # unisoc-su compatibility + pinned script
        UnisocShell.java           # EngineerMode reverse shell + cli-pie client
        Tool.java
        ToolCatalog.java (tools.json loader)
```

## Quick start (desktop)

```bash
cd app/desktop
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

Headless, for automation or a machine without a GUI:

```bash
python main.py --cli --export report.json
python main.py --cli --deep --summary
python main.py --cli --deep --export report.json --finder
python main.py --cli --open-finder --serial <adb-serial>
```

`--deep` adds partition discovery, sizes and security posture. It still issues
only read-only commands: `ls -l /dev/block/by-name/`, `cat /proc/partitions` and
`getenforce`.

Tests:

```bash
python -m unittest discover -s app/desktop/tests -v
```

## Report schema (v0.4, schema 2)

The JSON report is intentionally explicit about provenance and unknowns:

```json
{
  "schema": 2,
  "tool": { "name": "Root Toolkit", "version": "0.4.0" },
  "read_only": true,
  "serial": "…",
  "collected_at": "…",
  "adb": "adb version …",
  "device": { "manufacturer", "manufacturer_raw", "model", "device", "soc_manufacturer", "chipset", … },
  "android": { "release", "major", "sdk", "security_patch", "build_id", "fingerprint", … },
  "kernel": { "raw", "version", "branch", "rc", "kmi" },
  "intelligence": { "device_class", "treble", "dynamic_partitions", "virtual_ab", "current_slot", … },
  "partitions": { "count", "ab_slots", "boot_related", "other", "entries", "sizes", "boot_related_bytes" },
  "security": { "selinux", "verified_boot_state", "bootloader_locked", "avb_version", … }
}
```

`intelligence` is always derived from `getprop`. `partitions` and `security`
are populated by `--deep` (or the GUI checkbox) and stay `{}` otherwise.

Partition discovery lists `/dev/block/by-name` symlinks and classifies them:
A/B slots are detected from `_a`/`_b` suffixes, and documented boot-related
names (`boot`, `init_boot`, `vendor_boot`, `dtbo`, `vbmeta`, `super`, …) are
flagged. Sizes come from `/proc/partitions` and are attached per partition,
plus a `boot_related_bytes` total. Unknown names are shown, never dropped or
mapped to a guess.

The Finder link uses `mfr`, `model`, `android`, `kernel`, `chipset` and `spl`
only when the values are known, so the Finder can answer "unknown" honestly
instead of receiving a guessed value.

## Roadmap

1. ~~**Boot partition discovery**~~ — done in v0.3 (read-only listing and
   classification).
2. ~~**Read-only image export**~~ — done in desktop **v0.4.0**: `adb exec-out dd`
   for a user-selected `/dev/block/by-name/` entry, Hebrew preview,
   `--confirm-export`, SHA-256, `.meta.json` sidecar, and GUI flow with
   `TaskWorker` (no UI freeze).
3. ~~**Local matching**~~ — done in **v0.4.0**: `finder_dataset.json` synced
   from `docs/finder-data.js`, `local_matcher.py` offline evaluation, CLI
   `--match` / `--channel`, and parity tests against `docs/finder-engine.js`.
4. **Android companion parity** — shared JSON schema and Finder link are in place;
   the companion lists the 14 documented tools. Desktop-only features remain
   partition listing/export (`/dev/block/by-name` is not readable by ordinary
   apps).
5. ~~**Audit log**~~ — done in **v0.4.0**: `AuditLogger` JSONL with
   `sha256:<12-hex>` serial hashes only (see `SECURITY.md`), CLI/GUI
   `--audit-log`.

## Important

An ordinary Android application cannot silently grant itself root or access
protected partitions. MTK-specific service or diagnostic operations depend on
the exact chipset, firmware, permissions, and vendor interfaces. Support will be
added only for documented, compatible workflows; unverified exploit chains are
not bundled or triggered automatically.
