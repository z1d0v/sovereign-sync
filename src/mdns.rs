use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::UdpSocket;

use crate::{now_ms, MeshProfile};

pub const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub device_name: String,
    pub ip: String,
    pub port: u16,
    pub folders: Vec<String>,
    pub via_wifi_direct: bool,
    pub last_seen: i64,
}

#[derive(Debug, Clone)]
pub struct LocalAdvertiseInfo {
    pub device_id: String,
    pub device_name: String,
    pub port: u16,
    pub folders: Vec<String>,
}

/// Enumerate active non-loopback IPv4 interfaces (`(iface_name, ipv4)`).
pub fn list_local_ipv4_interfaces() -> Vec<(String, Ipv4Addr)> {
    let mut out = Vec::new();
    #[cfg(unix)]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null()
                    && ((*ifa.ifa_addr).sa_family as i32) == libc::AF_INET
                    && (ifa.ifa_flags & (libc::IFF_UP as u32)) != 0
                    && (ifa.ifa_flags & (libc::IFF_LOOPBACK as u32)) == 0
                {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    let name = if !ifa.ifa_name.is_null() {
                        std::ffi::CStr::from_ptr(ifa.ifa_name)
                            .to_string_lossy()
                            .into_owned()
                    } else {
                        String::new()
                    };
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        out.push((name, ip));
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    out
}

fn encode_dns_name(name: &str, buf: &mut Vec<u8>) {
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        buf.push(len as u8);
        buf.extend_from_slice(&bytes[..len]);
    }
    buf.push(0);
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0;

    loop {
        if pos >= pkt.len() {
            bail!("truncated dns name");
        }
        let len = pkt[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        } else if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                bail!("truncated dns compression pointer");
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            pos = ptr;
            jumps += 1;
            if jumps > 16 {
                bail!("dns compression loop");
            }
        } else {
            let l = len as usize;
            pos += 1;
            if pos + l > pkt.len() {
                bail!("truncated dns label");
            }
            labels.push(String::from_utf8_lossy(&pkt[pos..pos + l]).into_owned());
            pos += l;
        }
    }

    Ok((labels.join("."), end_pos.unwrap_or(pos)))
}

fn push_rr(buf: &mut Vec<u8>, name: &str, rtype: u16, ttl: u32, rdata: &[u8]) {
    encode_dns_name(name, buf);
    buf.extend_from_slice(&rtype.to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    buf.extend_from_slice(rdata);
}

pub fn build_mdns_query_for(profile: &MeshProfile) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    encode_dns_name(&profile.mdns_service_type, &mut pkt);
    pkt.extend_from_slice(&TYPE_PTR.to_be_bytes());
    pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
    pkt
}

pub fn build_mdns_query() -> Vec<u8> {
    build_mdns_query_for(&MeshProfile::valise())
}

pub fn build_mdns_announcement_for(
    profile: &MeshProfile,
    info: &LocalAdvertiseInfo,
    ip: Ipv4Addr,
    ttl: u32,
) -> Vec<u8> {
    let short_id = &info.device_id[..info.device_id.len().min(8)];
    let instance_name = format!(
        "{}-{short_id}.{}",
        profile.app_slug, profile.mdns_service_type
    );
    let host_name = format!("{}-{short_id}.local.", profile.app_slug);

    let mut pkt = Vec::with_capacity(256);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x8400u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    let mut ptr_rdata = Vec::new();
    encode_dns_name(&instance_name, &mut ptr_rdata);
    push_rr(&mut pkt, &profile.mdns_service_type, TYPE_PTR, ttl, &ptr_rdata);

    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&info.port.to_be_bytes());
    encode_dns_name(&host_name, &mut srv_rdata);
    push_rr(&mut pkt, &instance_name, TYPE_SRV, ttl, &srv_rdata);

    let mut txt_rdata = Vec::new();
    let entries = [
        format!("id={}", info.device_id),
        format!("name={}", info.device_name),
        "v=1".to_string(),
        format!("folders={}", info.folders.join(",")),
    ];
    for e in entries {
        let b = e.as_bytes();
        let len = b.len().min(255);
        txt_rdata.push(len as u8);
        txt_rdata.extend_from_slice(&b[..len]);
    }
    push_rr(&mut pkt, &instance_name, TYPE_TXT, ttl, &txt_rdata);

    push_rr(&mut pkt, &host_name, TYPE_A, ttl, &ip.octets());

    pkt
}

pub fn build_mdns_announcement(info: &LocalAdvertiseInfo, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    build_mdns_announcement_for(&MeshProfile::valise(), info, ip, ttl)
}

#[derive(Debug)]
pub enum ParsedMdnsPacket {
    QueryForService,
    Announcement(DiscoveredPeer),
    Other,
}

pub fn parse_mdns_packet_for(
    profile: &MeshProfile,
    pkt: &[u8],
    src_ip: IpAddr,
) -> Result<ParsedMdnsPacket> {
    if pkt.len() < 12 {
        return Ok(ParsedMdnsPacket::Other);
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut pos = 12;
    let mut is_service_query = false;
    let svc_norm = profile
        .mdns_service_type
        .trim_end_matches('.')
        .to_lowercase();

    for _ in 0..qdcount {
        let (qname, next) = decode_dns_name(pkt, pos)?;
        if next + 4 > pkt.len() {
            return Ok(ParsedMdnsPacket::Other);
        }
        pos = next + 4;
        if qname.to_lowercase() == svc_norm {
            is_service_query = true;
        }
    }

    let is_response = (flags & 0x8000) != 0;
    if !is_response {
        return Ok(if is_service_query {
            ParsedMdnsPacket::QueryForService
        } else {
            ParsedMdnsPacket::Other
        });
    }

    let total_rrs = ancount + nscount + arcount;
    let mut has_svc = false;
    let mut srv_port: Option<u16> = None;
    let mut txt_map: HashMap<String, String> = HashMap::new();
    let mut a_ip: Option<Ipv4Addr> = None;

    for _ in 0..total_rrs {
        if pos >= pkt.len() {
            break;
        }
        let (name, next) = decode_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            break;
        }
        let rdata = &pkt[rdata_start..rdata_end];
        let name_lower = name.to_lowercase();

        match rtype {
            TYPE_PTR => {
                if name_lower == svc_norm {
                    has_svc = true;
                }
            }
            TYPE_SRV => {
                if name_lower.ends_with(&svc_norm) && rdlen >= 6 {
                    has_svc = true;
                    srv_port = Some(u16::from_be_bytes([rdata[4], rdata[5]]));
                }
            }
            TYPE_TXT => {
                if name_lower.ends_with(&svc_norm) {
                    has_svc = true;
                    let mut p = 0;
                    while p < rdata.len() {
                        let l = rdata[p] as usize;
                        p += 1;
                        if p + l > rdata.len() {
                            break;
                        }
                        let kv = String::from_utf8_lossy(&rdata[p..p + l]);
                        if let Some((k, v)) = kv.split_once('=') {
                            txt_map.insert(k.to_string(), v.to_string());
                        }
                        p += l;
                    }
                }
            }
            TYPE_A => {
                if rdlen == 4 {
                    a_ip = Some(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
                }
            }
            _ => {}
        }
        pos = rdata_end;
    }

    if !has_svc {
        return Ok(ParsedMdnsPacket::Other);
    }

    let Some(device_id) = txt_map.get("id").cloned() else {
        return Ok(ParsedMdnsPacket::Other);
    };
    let device_name = txt_map
        .get("name")
        .cloned()
        .unwrap_or_else(|| format!("{} Device", profile.display_name));
    let folders: Vec<String> = txt_map
        .get("folders")
        .map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let ip_str = a_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| src_ip.to_string());
    let port = srv_port.unwrap_or(profile.default_sync_port);
    let via_wifi_direct = ip_str.starts_with("192.168.49.");

    Ok(ParsedMdnsPacket::Announcement(DiscoveredPeer {
        device_id,
        device_name,
        ip: ip_str,
        port,
        folders,
        via_wifi_direct,
        last_seen: now_ms(),
    }))
}

pub fn parse_mdns_packet(pkt: &[u8], src_ip: IpAddr) -> Result<ParsedMdnsPacket> {
    parse_mdns_packet_for(&MeshProfile::valise(), pkt, src_ip)
}

fn create_mdns_socket() -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = sock.set_reuse_port(true);
    }
    sock.set_nonblocking(true)?;
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT);
    sock.bind(&bind_addr.into())?;

    let ifaces = list_local_ipv4_interfaces();
    if ifaces.is_empty() {
        let _ = sock.join_multicast_v4(&MDNS_ADDR, &Ipv4Addr::UNSPECIFIED);
    } else {
        for (_, ip) in ifaces {
            let _ = sock.join_multicast_v4(&MDNS_ADDR, &ip);
        }
    }
    let _ = sock.set_multicast_loop_v4(true);
    let _ = sock.set_multicast_ttl_v4(255);

    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

fn poll_avahi_browse(profile: &MeshProfile, own_device_id: &str) -> Vec<DiscoveredPeer> {
    let avahi_svc = profile.avahi_service_type();
    let Ok(out) = std::process::Command::new("avahi-browse")
        .args(["-r", "-p", "-t", &avahi_svc])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut peers = Vec::new();
    for line in text.lines() {
        if !line.starts_with("=;") {
            continue;
        }
        let cols: Vec<&str> = line.splitn(10, ';').collect();
        if cols.len() < 10 || cols[2] != "IPv4" {
            continue;
        }
        let ip = cols[7].trim().to_string();
        if ip.is_empty() || ip.starts_with("127.") {
            continue;
        }
        let port = cols[8]
            .trim()
            .parse::<u16>()
            .unwrap_or(profile.default_sync_port);
        let txt_col = cols[9];
        let mut txt_map = HashMap::new();
        for token in txt_col.split('"') {
            let t = token.trim();
            if let Some((k, v)) = t.split_once('=') {
                txt_map.insert(k.to_string(), v.to_string());
            }
        }
        let Some(device_id) = txt_map.get("id").cloned() else {
            continue;
        };
        if device_id == own_device_id {
            continue;
        }
        let device_name = txt_map
            .get("name")
            .cloned()
            .unwrap_or_else(|| cols[3].to_string());
        let folders = txt_map
            .get("folders")
            .map(|s| {
                s.split(',')
                    .filter(|x| !x.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let via_wifi_direct = ip.starts_with("192.168.49.") || ip.starts_with("10.42.0.");
        peers.push(DiscoveredPeer {
            device_id,
            device_name,
            ip,
            port,
            folders,
            via_wifi_direct,
            last_seen: now_ms(),
        });
    }
    peers
}

fn is_avahi_available() -> bool {
    let sock_exists = std::path::Path::new("/run/avahi-daemon/socket").exists()
        || std::path::Path::new("/var/run/avahi-daemon/socket").exists();
    if !sock_exists {
        return false;
    }
    std::process::Command::new("avahi-publish-service")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub async fn run_mdns_service_for(
    profile: MeshProfile,
    info_provider: Arc<dyn Fn() -> LocalAdvertiseInfo + Send + Sync>,
    discoverable_check: Arc<dyn Fn() -> bool + Send + Sync>,
    discovered: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    own_device_id: String,
) {
    if is_avahi_available() {
        let avahi_svc = profile.avahi_service_type();
        tracing::info!("mDNS ({avahi_svc}): delegating exclusively to system avahi-daemon");
        let mut pub_child: Option<std::process::Child> = None;
        let mut tick = tokio::time::interval(Duration::from_millis(2500));
        loop {
            tick.tick().await;
            let want_pub = discoverable_check();

            if let Some(child) = pub_child.as_mut() {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    pub_child = None;
                }
            }

            if want_pub && pub_child.is_none() {
                let info = info_provider();
                let short_id = &info.device_id[..info.device_id.len().min(8)];
                let svc_name = format!("{}-{short_id}", profile.app_slug);
                let port_str = info.port.to_string();
                let id_txt = format!("id={}", info.device_id);
                let name_txt = format!("name={}", info.device_name);
                if let Ok(child) = std::process::Command::new("avahi-publish-service")
                    .args([&svc_name, &avahi_svc, &port_str, &id_txt, &name_txt, "v=1"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    pub_child = Some(child);
                }
            } else if !want_pub {
                if let Some(mut child) = pub_child.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }

            let own_clone = own_device_id.clone();
            let p_clone = profile.clone();
            if let Ok(found) =
                tokio::task::spawn_blocking(move || poll_avahi_browse(&p_clone, &own_clone)).await
            {
                let cutoff = now_ms() - 45_000;
                if let Ok(mut map) = discovered.write() {
                    for peer in found {
                        map.insert(peer.device_id.clone(), peer);
                    }
                    map.retain(|_, peer| peer.last_seen >= cutoff);
                }
            }
        }
    }

    tracing::info!(
        "mDNS ({}): avahi-daemon not found; using built-in pure-Rust mDNS engine",
        profile.mdns_service_type
    );
    let socket = match create_mdns_socket() {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("Raw mDNS socket unavailable ({e}); continuing with direct TCP");
            return;
        }
    };

    let mdns_dest: SocketAddr = SocketAddr::V4(SocketAddrV4::new(MDNS_ADDR, MDNS_PORT));
    let mut recv_buf = vec![0u8; 4096];
    let mut announce_tick = tokio::time::interval(Duration::from_secs(4));
    let mut expire_tick = tokio::time::interval(Duration::from_secs(10));
    let mut joined_ips: std::collections::HashSet<Ipv4Addr> = list_local_ipv4_interfaces()
        .into_iter()
        .map(|(_, ip)| ip)
        .collect();

    let _ = socket
        .send_to(&build_mdns_query_for(&profile), mdns_dest)
        .await;

    loop {
        tokio::select! {
            _ = announce_tick.tick() => {
                let ifaces = list_local_ipv4_interfaces();
                for (_, ip) in &ifaces {
                    if joined_ips.insert(*ip) {
                        let _ = socket.join_multicast_v4(MDNS_ADDR, *ip);
                    }
                }
                if discoverable_check() {
                    let info = info_provider();
                    for (_, ip) in &ifaces {
                        let pkt = build_mdns_announcement_for(&profile, &info, *ip, 120);
                        let _ = socket.send_to(&pkt, mdns_dest).await;
                    }
                }
                let _ = socket.send_to(&build_mdns_query_for(&profile), mdns_dest).await;
            }
            _ = expire_tick.tick() => {
                let cutoff = now_ms() - 45_000;
                if let Ok(mut map) = discovered.write() {
                    map.retain(|_, peer| peer.last_seen >= cutoff);
                }
            }
            res = socket.recv_from(&mut recv_buf) => {
                let Ok((n, src)) = res else { continue };
                let Ok(parsed) = parse_mdns_packet_for(&profile, &recv_buf[..n], src.ip()) else { continue };
                match parsed {
                    ParsedMdnsPacket::QueryForService => {
                        if discoverable_check() {
                            let info = info_provider();
                            for (_, ip) in list_local_ipv4_interfaces() {
                                let pkt = build_mdns_announcement_for(&profile, &info, ip, 120);
                                let _ = socket.send_to(&pkt, mdns_dest).await;
                            }
                        }
                    }
                    ParsedMdnsPacket::Announcement(peer) => {
                        if peer.device_id == own_device_id {
                            continue;
                        }
                        if let Ok(mut map) = discovered.write() {
                            map.insert(peer.device_id.clone(), peer);
                        }
                    }
                    ParsedMdnsPacket::Other => {}
                }
            }
        }
    }
}

pub async fn run_mdns_service(
    info_provider: Arc<dyn Fn() -> LocalAdvertiseInfo + Send + Sync>,
    discoverable_check: Arc<dyn Fn() -> bool + Send + Sync>,
    discovered: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    own_device_id: String,
) {
    run_mdns_service_for(
        MeshProfile::valise(),
        info_provider,
        discoverable_check,
        discovered,
        own_device_id,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mdns_announce_and_parse_roundtrip_and_isolation() {
        let signet = MeshProfile::new("signet", "Signet", "signet-v1", 47757);
        let valise = MeshProfile::valise();
        let info = LocalAdvertiseInfo {
            device_id: "0123456789abcdef0123456789abcdef".into(),
            device_name: "home-node".into(),
            port: 47757,
            folders: vec!["burner".into(), "console".into()],
        };
        let pkt = build_mdns_announcement_for(&signet, &info, Ipv4Addr::new(192, 168, 1, 50), 120);
        // Valise must ignore Signet announcements!
        let cross = parse_mdns_packet_for(&valise, &pkt, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)))
            .unwrap();
        assert!(matches!(cross, ParsedMdnsPacket::Other));

        let parsed =
            parse_mdns_packet_for(&signet, &pkt, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)))
                .unwrap();
        match parsed {
            ParsedMdnsPacket::Announcement(p) => {
                assert_eq!(p.device_id, info.device_id);
                assert_eq!(p.device_name, "home-node");
                assert_eq!(p.ip, "192.168.1.50");
                assert_eq!(p.port, 47757);
                assert_eq!(p.folders, vec!["burner", "console"]);
            }
            other => panic!("expected announcement, got {other:?}"),
        }
    }
}
