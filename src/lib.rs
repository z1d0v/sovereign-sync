//! `sovereign-sync` — Reusable, zero-cloud, peer-to-peer encrypted sync foundation.
//!
//! Designed to power multiple sovereign local-first applications (file vaults, password managers,
//! notes, etc.) with complete cryptographic domain separation via [`MeshProfile`]:
//! - Mutual-auth P-256 ECDH+ECDSA encrypted transport (`crypto`) with hardware-signer callback support
//! - Stealth-by-default Avahi/mDNS LAN discovery (`mdns`)
//! - Routerless Wi-Fi Direct link manager (`wifi_direct`)
//! - Zero-Knowledge Blind Anchor AEAD & keyed-convergent chunk store (`blind`)
//! - BIP-39 24-word recovery phrases & GF(256) k-of-n Shamir Secret Sharing (`recovery`)
//! - Deterministic fixed-bucket payload padding (`padding`)
//! - EIP-712-style domain-separated signed mutation envelopes & device revocation certs (`envelope`)
//! - 256-bucket Merkle state roots & Blind Anchor anti-rollback guard (`merkle`)
//! - Mobile 64 KiB AES-256-GCM at-rest stream format (`vls4`)
//! - Concurrent per-peer locking with deadlock-free simultaneous-dial tie-breaker (`peer_lock`)
//! - Causal Version Vectors (`vv`)

pub mod blind;
pub mod crypto;
pub mod envelope;
pub mod mdns;
pub mod merkle;
pub mod padding;
pub mod peer_lock;
pub mod recovery;
pub mod vls4;
pub mod vv;
pub mod wifi_direct;

use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_PROTOCOL_VERSION: u32 = 3;

/// Per-application cryptographic and network namespace profile so multiple sovereign apps
/// (e.g. Valise, Signet) share the same audited mesh stack without colliding on ports,
/// mDNS service names, Wi-Fi Direct SSIDs, or HKDF/HMAC domain-separation tags.
#[derive(Debug, Clone)]
pub struct MeshProfile {
    /// Short lowercase identifier used in mDNS instances and blind crypto labels (e.g. `"valise"`, `"signet"`).
    pub app_slug: String,
    /// Human-readable display name (e.g. `"Valise"`, `"Signet"`).
    pub display_name: String,
    /// Handshake HKDF/transcript domain tag (e.g. `"valise-v2"`, `"signet-v1"`).
    pub protocol_tag: String,
    /// Handshake protocol version number.
    pub protocol_version: u32,
    /// DNS-SD service type including `.local.` (e.g. `"_valise._tcp.local."`).
    pub mdns_service_type: String,
    /// Default TCP sync port.
    pub default_sync_port: u16,
    /// Wi-Fi Direct SSID / NetworkManager connection prefix (e.g. `"Valise"`, `"Signet"`).
    pub wifi_direct_prefix: String,
    /// Short passphrase prefix for Wi-Fi Direct AP (e.g. `"VL"`, `"SG"`).
    pub wifi_direct_pass_prefix: String,
    /// Hidden subdir name for opaque Blind Anchor chunk storage (e.g. `".valise-blind"`).
    pub blind_dir_name: String,
    /// Hidden prefix for atomic temp files (e.g. `".valise-tmp."`).
    pub tmp_prefix: String,
}

impl MeshProfile {
    pub fn valise() -> Self {
        Self {
            app_slug: "valise".into(),
            display_name: "Valise".into(),
            protocol_tag: "valise-v2".into(),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            mdns_service_type: "_valise._tcp.local.".into(),
            default_sync_port: 47747,
            wifi_direct_prefix: "Valise".into(),
            wifi_direct_pass_prefix: "VL".into(),
            blind_dir_name: ".valise-blind".into(),
            tmp_prefix: ".valise-tmp.".into(),
        }
    }

    pub fn signet() -> Self {
        Self {
            app_slug: "signet".into(),
            display_name: "Signet".into(),
            protocol_tag: "signet-v1".into(),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            mdns_service_type: "_signet._tcp.local.".into(),
            default_sync_port: 47757,
            wifi_direct_prefix: "Signet".into(),
            wifi_direct_pass_prefix: "SG".into(),
            blind_dir_name: ".signet-blind".into(),
            tmp_prefix: ".signet-tmp.".into(),
        }
    }

    pub fn new(
        app_slug: impl Into<String>,
        display_name: impl Into<String>,
        protocol_tag: impl Into<String>,
        default_sync_port: u16,
    ) -> Self {
        let slug = app_slug.into();
        let display = display_name.into();
        let pass_prefix: String = display
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(2)
            .collect::<String>()
            .to_uppercase();
        Self {
            mdns_service_type: format!("_{slug}._tcp.local."),
            wifi_direct_prefix: display.clone(),
            wifi_direct_pass_prefix: if pass_prefix.is_empty() {
                "SV".into()
            } else {
                pass_prefix
            },
            blind_dir_name: format!(".{slug}-blind"),
            tmp_prefix: format!(".{slug}-tmp."),
            app_slug: slug,
            display_name: display,
            protocol_tag: protocol_tag.into(),
            protocol_version: DEFAULT_PROTOCOL_VERSION,
            default_sync_port,
        }
    }

    /// Avahi short service type without `.local.` suffix (e.g. `"_valise._tcp"`).
    pub fn avahi_service_type(&self) -> String {
        self.mdns_service_type
            .trim_end_matches('.')
            .trim_end_matches(".local")
            .to_string()
    }
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
