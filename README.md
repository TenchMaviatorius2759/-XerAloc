# MiXplorer APK static recovery → Amaze File Manager

**Scope:** static metadata and DEX symbol recovery from locally supplied `MiXplorer_v6.72.4_B26122710.apk`. This is not a full decompilation or cryptographic decryption, and cannot restore a lost GitHub password.

## Verified baseline

- Package `com.mixplorer`, version `6.72.4`, build `26122710`.
- 562 ZIP entries; 1 DEX file; 12 native ELF libraries in four Android ABIs.
- DEX: **5,403** class definitions, **21,367** field IDs, **36,608** method IDs, **39,176** strings.
- Manifest: **49** permission names; **54** components (28 activities, 17 services, 6 receivers, 3 providers).
- Static evidence for Shizuku, FTP/SFTP/SMB/HTTP/DLNA, cloud and archive systems. Static evidence does not establish operational functionality.

The APK contains `.pk8` private-key-formatted assets. These files, the APK itself, and raw proprietary bytecode are deliberately **not published** in this public repository.

## Local usage

Python 3.10+ and the original APK (not tracked) required:

```bash
python3 tools/apk_static_audit.py /path/to/MiXplorer_v6.72.4_B26122710.apk --json apk_inventory.json
python3 tools/recover_dex_symbols.py /path/to/MiXplorer_v6.72.4_B26122710.apk --out /private/location/symbols
python3 -m unittest discover -s tests -v
```

Symbol extraction writes class hierarchy, field identifiers, method signatures and code offsets, **not method bodies**. Keep the export private and never commit sensitive material to this repository.

## Documents

- [Reverse-engineering report](docs/REVERSE_ENGINEERING_REPORT.md)
- [Amaze integration roadmap](docs/AMAZE_INTEGRATION_PLAN.md)
- [Reproducible summary](docs/apk_inventory_summary.json)

Amaze File Manager is GPL-3.0-or-later: reimplement features using compatible libraries and independent code rather than copying unlicensed proprietary implementations. No Amaze source has been modified or built yet.

**Status:** static analysis and DEX signature extraction tested locally. No full resource decompilation, emulator validation or installable APK build was performed.
