use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::sync::{Arc, Mutex};

use crate::mdns::list_local_ipv4_interfaces;
use crate::MeshProfile;

pub const WIFI_DIRECT_GO_IP: &str = "192.168.49.1";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WifiDirectStatus {
    pub active: bool,
    pub mode: String, // "inactive" | "nmcli_direct" | "wpa_p2p"
    pub interface: Option<String>,
    pub ssid: Option<String>,
    pub passphrase: Option<String>,
    pub local_ip: Option<String>,
    pub sync_port: u16,
    pub wifi_qr_payload: Option<String>,
    pub message: String,
}

#[derive(Clone)]
pub struct WifiDirectManager {
    state: Arc<Mutex<WifiDirectStatus>>,
    sync_port: u16,
    ssid_prefix: String,
    pass_prefix: String,
    conn_name: String,
}

impl WifiDirectManager {
    pub fn new(sync_port: u16) -> Self {
        Self::with_profile(&MeshProfile::valise(), sync_port)
    }

    pub fn with_profile(profile: &MeshProfile, sync_port: u16) -> Self {
        Self {
            state: Arc::new(Mutex::new(WifiDirectStatus {
                active: false,
                mode: "inactive".into(),
                sync_port,
                message: "Ready for routerless PC <-> Phone sync anywhere".into(),
                ..Default::default()
            })),
            sync_port,
            ssid_prefix: profile.wifi_direct_prefix.clone(),
            pass_prefix: profile.wifi_direct_pass_prefix.clone(),
            conn_name: format!("{}-Direct", profile.wifi_direct_prefix),
        }
    }

    pub fn status(&self) -> WifiDirectStatus {
        let mut st = self.state.lock().unwrap().clone();
        if !st.active {
            for (iface, ip) in list_local_ipv4_interfaces() {
                if iface.starts_with("p2p-") || ip.to_string().starts_with("192.168.49.") {
                    st.active = true;
                    st.mode = "wpa_p2p".into();
                    st.interface = Some(iface);
                    st.local_ip = Some(ip.to_string());
                    st.message = "Active Wi-Fi Direct interface detected".into();
                    break;
                }
            }
        }
        st
    }

    fn detect_wifi_interface() -> Option<String> {
        if let Ok(out) = Command::new("nmcli")
            .args(["-t", "-f", "DEVICE,TYPE", "device"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some((dev, typ)) = line.split_once(':') {
                        if typ == "wifi" && !dev.starts_with("p2p-") {
                            return Some(dev.to_string());
                        }
                    }
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if e.path().join("wireless").exists() && !name.starts_with("p2p-") {
                    return Some(name);
                }
            }
        }
        None
    }

    fn run_cmd(program: &str, args: &[&str]) -> Result<String> {
        let out = Command::new(program).args(args).output()?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Err(anyhow!(
                "{} {:?} failed: {} {}",
                program,
                args,
                stderr,
                stdout
            ))
        }
    }

    fn make_wifi_qr(ssid: &str, pass: &str) -> String {
        let esc = |s: &str| {
            s.replace('\\', "\\\\")
                .replace(';', "\\;")
                .replace(',', "\\,")
                .replace(':', "\\:")
        };
        format!("WIFI:T:WPA;S:{};P:{};;", esc(ssid), esc(pass))
    }

    pub fn start(&self, short_device_id: &str) -> Result<WifiDirectStatus> {
        let wifi_iface = Self::detect_wifi_interface()
            .ok_or_else(|| anyhow!("No Wi-Fi interface detected on this machine"))?;

        let short = &short_device_id[..short_device_id.len().min(6)];
        let ssid = format!("{}-{short}", self.ssid_prefix);
        let pass = format!("{}-{short}-direct", self.pass_prefix);

        if Self::run_cmd(
            "nmcli",
            &[
                "device",
                "wifi",
                "hotspot",
                "ifname",
                &wifi_iface,
                "con-name",
                &self.conn_name,
                "ssid",
                &ssid,
                "password",
                &pass,
            ],
        )
        .is_ok()
        {
            std::thread::sleep(std::time::Duration::from_millis(700));
            let local_ip = list_local_ipv4_interfaces()
                .into_iter()
                .find(|(n, _)| n == &wifi_iface)
                .map(|(_, ip)| ip.to_string())
                .unwrap_or_else(|| "10.42.0.1".to_string());

            let qr = Self::make_wifi_qr(&ssid, &pass);
            let st = WifiDirectStatus {
                active: true,
                mode: "nmcli_direct".into(),
                interface: Some(wifi_iface),
                ssid: Some(ssid),
                passphrase: Some(pass),
                local_ip: Some(local_ip),
                sync_port: self.sync_port,
                wifi_qr_payload: Some(qr),
                message: "Direct Wi-Fi active (DHCP + mDNS enabled). Scan QR on Android to connect!"
                    .into(),
            };
            *self.state.lock().unwrap() = st.clone();
            return Ok(st);
        }

        let resp = Self::run_cmd("wpa_cli", &["-i", &wifi_iface, "p2p_group_add"])?;
        if !resp.contains("OK") {
            return Err(anyhow!(
                "Neither nmcli hotspot nor wpa_cli P2P succeeded: {resp}"
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(800));
        let p2p_iface = Self::find_p2p_interface().unwrap_or_else(|| format!("p2p-{wifi_iface}-0"));
        let status_txt =
            Self::run_cmd("wpa_cli", &["-i", &p2p_iface, "status"]).unwrap_or_default();
        let mut p2p_ssid = None;
        let mut p2p_pass = None;
        for line in status_txt.lines() {
            if let Some(v) = line.strip_prefix("ssid=") {
                p2p_ssid = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("passphrase=") {
                p2p_pass = Some(v.to_string());
            }
        }
        if p2p_pass.is_none() {
            p2p_pass = Self::run_cmd("wpa_cli", &["-i", &p2p_iface, "p2p_get_passphrase"]).ok();
        }
        let _ = Self::run_cmd("wpa_cli", &["-i", &p2p_iface, "wps_pbc"]);

        let local_ip = list_local_ipv4_interfaces()
            .into_iter()
            .find(|(n, _)| n == &p2p_iface)
            .map(|(_, ip)| ip.to_string())
            .unwrap_or_else(|| WIFI_DIRECT_GO_IP.to_string());

        let qr = match (&p2p_ssid, &p2p_pass) {
            (Some(s), Some(p)) => Some(Self::make_wifi_qr(s, p)),
            _ => None,
        };

        let st = WifiDirectStatus {
            active: true,
            mode: "wpa_p2p".into(),
            interface: Some(p2p_iface),
            ssid: p2p_ssid,
            passphrase: p2p_pass,
            local_ip: Some(local_ip),
            sync_port: self.sync_port,
            wifi_qr_payload: qr,
            message: "Wi-Fi Direct P2P Group Owner active (WPS PBC open for Android)".into(),
        };
        *self.state.lock().unwrap() = st.clone();
        Ok(st)
    }

    pub fn trigger_wps_pbc(&self) -> Result<String> {
        let st = self.state.lock().unwrap().clone();
        if !st.active || st.mode != "wpa_p2p" {
            return Err(anyhow!(
                "WPS Push-Button is only needed in wpa_p2p mode (in nmcli_direct mode, scan the Wi-Fi QR)"
            ));
        }
        let iface = st
            .interface
            .ok_or_else(|| anyhow!("no active p2p interface"))?;
        Self::run_cmd("wpa_cli", &["-i", &iface, "wps_pbc"])
    }

    pub fn stop(&self) -> Result<WifiDirectStatus> {
        let prev = self.state.lock().unwrap().clone();
        if prev.active {
            if prev.mode == "wpa_p2p" {
                if let Some(iface) = prev.interface {
                    let _ =
                        Self::run_cmd("wpa_cli", &["-i", &iface, "p2p_group_remove", &iface]);
                }
            } else if prev.mode == "nmcli_direct" || prev.mode == "nmcli_hotspot" {
                let _ = Self::run_cmd("nmcli", &["connection", "down", &self.conn_name]);
                let _ = Self::run_cmd("nmcli", &["connection", "delete", &self.conn_name]);
            }
        }
        let next = WifiDirectStatus {
            active: false,
            mode: "inactive".into(),
            sync_port: self.sync_port,
            message: "Wi-Fi Direct stopped".into(),
            ..Default::default()
        };
        *self.state.lock().unwrap() = next.clone();
        Ok(next)
    }

    fn find_p2p_interface() -> Option<String> {
        let entries = std::fs::read_dir("/sys/class/net").ok()?;
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("p2p-") {
                return Some(name);
            }
        }
        None
    }
}
