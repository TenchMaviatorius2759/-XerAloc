# Amaze File Manager independent feature integration roadmap

Upstream: [TeamAmaze/AmazeFileManager](https://github.com/TeamAmaze/AmazeFileManager), branch `release/4.0` observed 2026-12-30. Amaze already advertises root browsing, AES, multiple tabs, archive operations and optional cloud plugin; avoid duplicating existing functionality. MiXplorer is used only as a **behavioral reference**, not a source of code to copy.

## Priority 1: Shizuku-backed filesystem access

Review Amaze root/SAF interfaces. Implement a distinct Shizuku adapter with explicit consent and capability checks. Handle service not installed, denied permission, binder death, file operation cancellation and Android version differences. No silent privilege escalation. Provide mocks and Android integration tests.

## Priority 2: File-operation robustness

Create a transaction/queue abstraction for copy, move, extract and remote transfers. Support resumable tasks where possible, progress notifications, cancellation, conflict policies, checksums and safe retries. Never delete original source on failed/partial move. Test multiple storage backends, disk full and network drops.

## Priority 3: Network backends

Implement or improve SFTP, SMB and WebDAV using appropriately licensed libraries. SFTP host keys must be verified; WebDAV should validate TLS; do not log plaintext credentials. Store tokens/credentials via Android Keystore and user-controlled encrypted storage. Test failed authentication, symlinks, huge files and session expiry.

## Priority 4: Archives and code/text viewers

Audit existing libraries. Ensure Zip Slip protection, bounded memory, streaming access, correct name encodings and safe temporary-file cleanup. Build automated tests using crafted archive samples.

## Priority 5: Opt-in network-share servers

Only after a threat model. Disabled by default, authenticated and limited to explicitly approved paths; review Android foreground-service and local-network policies. Treat exported components as attack surfaces.

## Suggested architecture

```text
UI Activities & Fragments
└── File Operation / Transaction Coordinator
    ├── Local SAF adapter
    ├── Root / Shizuku adapter (optional, explicit consent)
    ├── SFTP adapter
    ├── SMB adapter
    └── WebDAV adapter
```

**Merge criteria:** license compatibility with Amaze GPL-3.0-or-later; no copied proprietary MiXplorer implementations; validated permission boundaries; no credentials in logs; deterministic unit tests and Android integration tests; source data integrity in failure cases.

**Implementation status:** roadmap only. No Amaze source change or Android build completed in this phase.
