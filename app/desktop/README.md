# Desktop companion (Python)

The desktop app is the main control center. It uses Python 3.11+ and PySide6 for
the UI, and it only performs read-only ADB inspection.

## What it does

- Lists authorized devices from `adb devices -l` and lets you pick one.
- Reads all system properties in a single `adb shell getprop` round-trip.
- Reads the kernel with `adb shell uname -r` and parses version/branch/KMI.
- Normalizes manufacturer and chipset to the Finder's documented values.
- Derives device intelligence: device class, Treble, dynamic partitions,
  Virtual A/B, current slot, build type/tags.
- **Deep scan** (opt-in): lists `/dev/block/by-name` symlinks, detects A/B slots,
  flags boot-related partitions, and reads `getenforce` plus verified-boot and
  bootloader-lock properties.
- Shows the report in a table and exports versioned JSON.
- Opens or copies a Finder deep link for the selected device.
- **Offline matching (v0.4.0)** — same exploit/port/research statuses as the
  browser Finder via bundled `finder_dataset.json` and `local_matcher.py`
  (`--match`, optional `--channel` / `--shizuku`).
- **Partition export (v0.4.0)** — read-only `adb exec-out dd` with preview,
  explicit `--confirm-export`, SHA-256 and `.meta.json` metadata (GUI button +
  background worker).
- **Audit log (v0.4.0)** — optional `--audit-log` JSONL without raw serials.
- Uses a Hebrew, right-to-left GUI; the command-line help, status messages and
  human-readable summary are Hebrew as well. JSON keys, schema values and CLI
  flags are unchanged.

## Run

```bash
cd app/desktop
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

ADB must be installed and available on PATH. No device changes are performed.

## CLI

```bash
python main.py --cli                        # JSON to stdout
python main.py --cli --deep --summary       # human-readable, incl. partitions
python main.py --cli --export report.json
python main.py --cli --deep --export report.json --finder
python main.py --cli --open-finder
python main.py --cli --serial ABC123
python main.py --cli --match --channel app
python main.py --cli --deep --export-partition boot_a --output boot_a.img
python main.py --cli --deep --export-partition boot_a --output boot_a.img --confirm-export
python main.py --cli --export report.json --audit-log audit.jsonl
```

The CLI path does not import PySide6, so it works on servers and in CI.

## Deep scan (read-only)

The only extra commands are:

| Command | Purpose |
|---|---|
| `adb shell ls -l /dev/block/by-name/` | partition names + symlink targets |
| `adb shell cat /proc/partitions` | partition sizes in 1024-byte blocks |
| `adb shell getenforce` | current SELinux mode |

Nothing is opened, `dd`'ed, pulled, or written. If `/dev/block/by-name` is
hidden by the vendor or the shell lacks permission, the partition section stays
empty instead of failing the report. When sizes are available they are attached
per partition and summed for the boot-related set (`boot_related_bytes`).

Partition classification:

- A/B slots detected from `_a`/`_b` suffixes (`ab_slots: ["a", "b"]`).
- Boot-related base names flagged: `boot`, `init_boot`, `vendor_boot`, `dtbo`,
  `vbmeta`, `vbmeta_system`, `vbmeta_vendor`, `recovery`, `super`, `metadata`,
  `misc`, `persist`, `odm`, `vendor`, `system`, `product`.
- Every other name is listed under `other` — never dropped.

This is diagnostic evidence only. A partition list is not proof that a device is
rootable, and the app never suggests or runs an exploit.

## Tests

```bash
python -m unittest discover -s app/desktop/tests -v
```

**108** automated tests cover property parsing, kernel parsing,
manufacturer/chipset normalization, report construction, Finder URLs, file export,
partition listing (including hyphenated names such as `vendor-boot_a`), read-only
partition export validation, offline matcher parity with `finder-engine.js`,
audit logging privacy, report export privacy, Android catalog invariants, and
Hebrew/RTL GUI localization. They never call ADB and never need a device.

```bash
node app/desktop/tests/test_finder.js
```

## Safety

- Read-only: no `push`, `pull` of protected partitions, `dd`, `flash`, `reboot`,
  or shell command that changes state.
- Unknown values stay empty; the app never invents a model, chipset, or kernel.
- The Finder link is a diagnostic aid, not an authorization to run an exploit.
