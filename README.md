# MiXplorer APK static recovery → Amaze File Manager

**Scope:** reproducible read-only analysis and technical documentation from locally supplied `MiXplorer_v6.72.4_B26122710.apk`. Complete Dalvik method-body disassembly and resource/ELF analysis were performed locally; this repository only contains safe tooling and documentation, not the proprietary binary output. This does not restore original Java/Kotlin/C++ code or lost GitHub credentials.

## Verified baseline

- Package `com.mixplorer`, version `6.72.4`, build `26122710`.
- 562 ZIP entries; 1 DEX file; 12 native ELF libraries in four Android ABIs.
- DEX: **5,403** class definitions, **21,367** field IDs, **36,608** method IDs, **39,176** strings.
- Manifest: **49** permission names; **54** components (28 activities, 17 services, 6 receivers, 3 providers).
- Static evidence for Shizuku, FTP/SFTP/SMB/HTTP/DLNA, cloud and archive systems. Static evidence does not establish operational functionality.

The APK contains `.pk8` private-key-formatted assets. These files, the APK itself, and raw proprietary bytecode are deliberately **not published** in this public repository.

## Extended recovery (2026-12-30)

- **5,403** class definitions, **31,087** declared methods and **29,798** method bodies fully traversed as Dalvik instructions; zero decoding errors after checking payload formats.
- **945,919** instruction records or payload blocks; **135** binary Android XML documents decoded.
- **1,953** resource IDs extracted and **12** ELF libraries disassembled (four ABIs).
- Two embedded GZIP assets decoded (SQLite packages list of 3,381 rows; JavaScript). Four `.pk8` entries are valid unencrypted PKCS#8 keys and must not be published.
- See [detailed report (Russian)](docs/DECOMPILATION_REPORT_RU.md) and [machine-readable results](docs/decompilation_summary.json).
- Local private recovery bundle preserves all 562 APK files, code listings, resources and tools; not uploaded here due to public-repository exposure.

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

**Status:** Dalvik body disassembly, Android resource decoding, native ELF disassembly and APK extraction completed locally. No complete high-level Java/Kotlin/C++ source recovery, emulator validation, cryptographic runtime-string recovery or installable APK rebuild has been performed.
