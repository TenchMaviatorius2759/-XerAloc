# MiXplorer 6.72.4 / build 26122710 — static APK recovery

Analysis date: **2026-12-30**. Source: locally supplied APK. No dynamic execution; binary AndroidManifest.xml and DEX headers/string/type/class tables were parsed with the scripts in this repository.

## Verified technical metadata

| Metric | Value |
|---|---:|
| Package | `com.mixplorer` |
| Version / versionCode | `6.72.4` / `26122710` |
| minSdk / targetSdk | 9 / 37 |
| APK size, bytes | 8,316,879 |
| ZIP entries | 562 |
| Total uncompressed bytes | 17,657,947 |
| DEX files | 1 (`classes.dex`, 6,740,484 bytes) |
| DEX class definitions | 5,403 |
| DEX types | 6,896 |
| DEX method IDs | 36,608 |
| DEX field IDs | 21,367 |
| DEX string IDs | 39,176 |
| DEX proto IDs | 8,674 |
| Native ELF libraries | 12 / 4 ABIs |
| Manifest permissions | 49 distinct names |
| Android components | 54 |

The component split is **28 activities, 17 services, 6 receivers, 3 providers**. Of these, **45 explicitly declare exported=true** (24 activities, 12 services, 6 receivers, 3 providers). Export does not alone demonstrate a vulnerability; intent filters, component-level permissions, validation and Android security rules must be assessed.

## Functional signals (not guaranteed working features)

- **Shizuku:** `com.mixplorer.providers.ShizukuProvider`, `moe.shizuku.manager.permission.API_V23`, associated DEX identifiers.
- **Network servers:** manifest services `FTPServerService`, `SFTPServerService`, `SMBServerService`, `HTTPServerService`, `DLNAServerService`; configuration activities, widgets and tiles.
- **Cloud/protocol:** DEX identifiers reference Dropbox, OneDrive, WebDAV, SSH/SFTP, FTP, SMB/CIFS. Exact protocol support and auth flows have not been tested.
- **Archives:** declared Archive/Extract activities and references to 7z/RAR/ZIP components; format/version support untested.
- **Root and privileged access:** root/su string signals and Shizuku integration; behavior untested.
- **Other functionality:** media player, text/code/hex/SQLite viewers, duplicate-finder service, Termux integration, local HTTP server UI.

## Native libraries

For each of arm64-v8a, armeabi-v7a, x86 and x86_64 the package contains `libconscrypt_jni.so`, `libmixbox.so`, `libmixr.so`. `readelf -Ws` of arm64 `libmixbox.so` showed exported `JNI_OnLoad`; `libmixr.so` showed no obvious Java_* exports in the inspected dynamic symbol table. This is **not proof** of native-code encryption; internal registration or hidden/stripped symbols can explain it.

## Sensitive assets

Four `assets/data/keys/*.pk8` entries are present. These may be public Android test keys, but their contents should not be published before provenance review. The APK requests powerful permissions including MANAGE_EXTERNAL_STORAGE, QUERY_ALL_PACKAGES and REQUEST_INSTALL_PACKAGES; their appearance is compatible with a file manager. No APK credential or private GitHub account password was recovered.

## Recovery limits and next steps

The local tools extracted the manifest inventory and could export **5,403 class signatures, 21,367 field signatures, 36,608 method signatures** with code offsets. These are **symbol records, not recovered Java/Kotlin methods**. The build remains obfuscated; original names, comments, build scripts and Git history cannot be reconstructed faithfully. No claims are made about cryptographic decryption, secret recovery, installable APK rebuild, dynamic functional tests or complete native disassembly.

To regenerate metadata: run the commands in [README](../README.md). To implement features in Amaze, follow [the independent integration roadmap](AMAZE_INTEGRATION_PLAN.md).
