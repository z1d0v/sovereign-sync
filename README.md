# sovereign-sync

Reusable, zero-cloud, peer-to-peer encrypted sync foundation in Rust for local-first applications (file vaults, password managers, notes, etc.) over home Wi-Fi (LAN) and routerless Wi-Fi Direct.

## Modules

| Module | Purpose |
|---|---|
| **`MeshProfile`** (`lib.rs`) | Per-app network & cryptographic isolation (`app_slug`, `protocol_tag`, mDNS service type, sync port, Wi-Fi Direct SSID prefix, blind dir) |
| **`crypto`** | Mutual-auth Noise-style ECDH/ECDSA P-256 encrypted transport with 6-digit SAS confirmation & `ExternalP256Signer` hardware keystore callback (Android StrongBox/TEE compatible) |
| **`blind`** | Zero-Knowledge Blind Anchor `VaultKey` AEAD metadata + keyed-convergent ChaCha20-Poly1305 chunk store & garbage collection |
| **`recovery`** | Standard BIP-39 24-word recovery phrases + GF(256) k-of-n Shamir Secret Sharing (`2-of-3`, etc.) with checksummed share encoding |
| **`padding`** | Deterministic fixed-bucket payload padding (`1 KiB`, `4 KiB`, `16 KiB`, …) to hide secret/entry lengths from Blind Anchors |
| **`envelope`** | EIP-712-style domain-separated signed mutation envelopes + signed `DeviceRevocationCert`s verifiable by Blind Anchors without decrypting |
| **`merkle`** | Deterministic 256-bucket Merkle state roots (32-byte ~2 ms parity check) + `RollbackGuard` anti-equivocation detector |
| **`vls4`** | 64 KiB frame AES-256-GCM streaming at-rest encryption (byte-compatible with Android hardware-wrapped DEK storage) |
| **`mdns` & `wifi_direct`** | Stealth-by-default Avahi/mDNS LAN discovery + routerless NetworkManager Wi-Fi Direct AP |
| **`vv` & `peer_lock`** | Multi-master Version Vectors + concurrent per-peer locking with deadlock-free simultaneous-dial tie-breaker |

## License

MIT — see [LICENSE](LICENSE).
