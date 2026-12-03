use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoclConfig {
    pub global: GlobalConfig,
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    #[serde(default)]
    pub peer_ranges: Vec<PeerRangeConfig>,
    #[serde(default)]
    pub prefixes: Vec<PrefixConfig>,
    #[serde(default)]
    pub archive: ArchiveConfig,
    /// Forwarding what this daemon's sessions see to a monitoring station (RFC 7854).
    #[serde(default)]
    pub bmp: BmpConfig,
}

/// `[bmp]`: forwarding this daemon's sessions to a monitoring station.
///
/// The station is a `bgpviews`-style collector, and focl is the exporter: BMP has no
/// station-initiated mode, so this daemon dials and the station never dials back. Absent this
/// table, nothing is exported and no socket is opened.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BmpConfig {
    #[serde(default)]
    pub enabled: bool,
    /// One connection per station. Two stations may carry the two directions of the same session:
    /// what the peers sent us (Adj-RIB-In) and what we sent them (Adj-RIB-Out), which a station
    /// records under different views and therefore as different connections.
    #[serde(default)]
    pub stations: Vec<BmpStationConfig>,
    /// Exporter name the station records as this feed's identity.
    #[serde(default = "default_bmp_sys_name")]
    pub sys_name: String,
    #[serde(default = "default_bmp_sys_descr")]
    pub sys_descr: String,
    /// Interval between Statistics Reports. They are the only liveness signal BMP offers, so a
    /// station behind a stateful firewall needs this shorter than that firewall's idle timeout.
    #[serde(default = "default_bmp_stats_interval")]
    pub stats_interval_secs: u64,
    /// Frames that may wait for the station before the session is dropped. Sized to absorb one
    /// full table: a station that cannot keep up ends the connection, which the archive records as
    /// a gap, rather than losing frames silently or stalling a BGP session.
    #[serde(default = "default_bmp_queue")]
    pub queue_frames: usize,
    /// Shortest interval between two table requests for the same peer. A station that reconnects in
    /// a loop must not be able to make this daemon ask its peers for a full table each time.
    #[serde(default = "default_bmp_redump_cooldown")]
    pub redump_cooldown_secs: u64,
}

impl Default for BmpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stations: Vec::new(),
            sys_name: default_bmp_sys_name(),
            sys_descr: default_bmp_sys_descr(),
            stats_interval_secs: default_bmp_stats_interval(),
            queue_frames: default_bmp_queue(),
            redump_cooldown_secs: default_bmp_redump_cooldown(),
        }
    }
}

/// One `[[bmp.stations]]` table: a connection this daemon opens to a station.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BmpStationConfig {
    /// The station's `host:port`.
    pub address: String,
    /// What this connection carries. `false` (the default) is pre-policy Adj-RIB-In, what the
    /// peers sent us. `true` is Adj-RIB-Out (RFC 8671), what we sent them, flagged with `O` and
    /// `L` so a station can tell it apart from the inbound direction.
    #[serde(default)]
    pub rib_out: bool,
    /// Peers to export on this connection, by configured address or name. Empty exports every
    /// peer that comes up.
    #[serde(default)]
    pub peers: Vec<String>,
    /// When this station connects while peers are already up, ask those peers to resend their
    /// tables (RFC 2918), so the station records a baseline instead of starting from changes only.
    /// Ignored on a `rib_out` connection, which carries no tables to rebuild.
    #[serde(default = "default_true")]
    pub redump_on_connect: bool,
}

fn default_bmp_sys_name() -> String {
    "focl".to_string()
}

fn default_bmp_sys_descr() -> String {
    concat!("focl ", env!("CARGO_PKG_VERSION")).to_string()
}

fn default_bmp_stats_interval() -> u64 {
    60
}

fn default_bmp_queue() -> usize {
    65_536
}

fn default_bmp_redump_cooldown() -> u64 {
    300
}

impl FoclConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML in {}", path.display()))?;
        cfg.validate()
            .with_context(|| format!("config validation failed for {}", path.display()))?;
        Ok(cfg)
    }

    /// Refuses a `[bmp]` table that cannot do what it says.
    ///
    /// Every rule here exists because the alternative fails silently: a missing station exports
    /// nothing, an unparseable one only fails once the daemon is running, and a peer name that
    /// matches no configured peer would look like a healthy feed of an idle session.
    fn validate_bmp(&self) -> Result<()> {
        if !self.bmp.enabled {
            if !self.bmp.stations.is_empty() {
                bail!("[[bmp.stations]] is set but [bmp].enabled is false");
            }
            return Ok(());
        }
        if self.bmp.stations.is_empty() {
            bail!("[bmp].enabled requires at least one [[bmp.stations]] entry");
        }
        // One connection per station address: a station serves one view per listening port, so a
        // second connection to the same port would replace the first rather than add a direction.
        let mut seen: std::collections::HashMap<&str, bool> = std::collections::HashMap::new();
        for station in &self.bmp.stations {
            if station.address.parse::<std::net::SocketAddr>().is_err() {
                bail!(
                    "[[bmp.stations]].address {} is not host:port",
                    station.address
                );
            }
            if let Some(first_rib_out) = seen.insert(station.address.as_str(), station.rib_out) {
                bail!(
                    "[[bmp.stations]] names {} twice (rib_out {first_rib_out} and {}); a station \
                     serves one view per port, so use one entry per direction and port",
                    station.address,
                    station.rib_out
                );
            }
        }
        if self.bmp.sys_name.trim().is_empty() {
            bail!(
                "[bmp].sys_name must not be empty; the station records it as this feed's identity"
            );
        }
        if self.bmp.stats_interval_secs == 0 {
            bail!("[bmp].stats_interval_secs must be at least 1");
        }
        if self.bmp.queue_frames == 0 {
            bail!("[bmp].queue_frames must be at least 1");
        }
        if self.bmp.redump_cooldown_secs == 0 {
            bail!("[bmp].redump_cooldown_secs must be at least 1; a station that flaps must not pull a table on every reconnect");
        }
        for station in &self.bmp.stations {
            if station.rib_out && station.redump_on_connect {
                // An outbound connection describes what this daemon sends; there is no table for the
                // station to rebuild, so the setting would silently ask peers for transfers nobody
                // needs.
                bail!(
                    "[[bmp.stations]] {} sets redump_on_connect with rib_out = true; an Adj-RIB-Out \
                     connection has no table to rebuild",
                    station.address
                );
            }
        }
        for station in &self.bmp.stations {
            for wanted in &station.peers {
                let known = self.peers.iter().any(|peer| {
                    peer.address == *wanted || peer.name.as_deref() == Some(wanted.as_str())
                });
                if !known {
                    bail!(
                        "[[bmp.stations]].peers names {wanted}, which is neither a peer address \
                         nor a peer name"
                    );
                }
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.global.asn == 0 {
            bail!("[global].asn must be non-zero");
        }

        if self.global.router_id.parse::<std::net::Ipv4Addr>().is_err() {
            bail!("[global].router_id must be a valid IPv4 address");
        }

        // One peer per address: an inbound connection matches a peer by IP, so
        // two spellings of the same address (`192.0.2.1` and `::ffff:192.0.2.1`)
        // would leave the choice of peer, its remote AS and its key undefined.
        let mut seen: std::collections::HashMap<std::net::IpAddr, &str> =
            std::collections::HashMap::new();
        for peer in &self.peers {
            if let Ok(address) = peer.address.parse::<std::net::IpAddr>() {
                if let Some(first) = seen.insert(address.to_canonical(), peer.address.as_str()) {
                    bail!(
                        "peers {first} and {} are the same address in different spellings",
                        peer.address
                    );
                }
            }
            if peer.remote_as == 0 {
                bail!("peer {} has invalid remote_as 0", peer.address);
            }
            if peer.remote_port == 0 {
                bail!("peer {} has invalid remote_port 0", peer.address);
            }
            if peer.hold_time_secs != 0 && peer.hold_time_secs < 3 {
                bail!(
                    "peer {} has invalid hold_time_secs {}; must be 0 or >=3",
                    peer.address,
                    peer.hold_time_secs
                );
            }
            if let Some(local) = &peer.local_address {
                let ok = local.parse::<std::net::SocketAddr>().is_ok()
                    || local.parse::<std::net::IpAddr>().is_ok();
                if !ok {
                    bail!(
                        "peer {} has invalid local_address {}; expected IP or socket address",
                        peer.address,
                        local
                    );
                }
            }
            validate_peer_auth(peer)?;
        }

        self.validate_bmp()?;
        self.validate_peer_ranges()?;

        for prefix in &self.prefixes {
            prefix.network.parse::<IpNet>().with_context(|| {
                format!("invalid IP prefix in [[prefixes]]: {}", prefix.network)
            })?;
            if prefix.dev_attr255_interval_secs == Some(0) {
                bail!(
                    "[[prefixes]] {} has invalid dev_attr255_interval_secs; must be > 0",
                    prefix.network
                );
            }
        }

        self.archive.validate()?;

        Ok(())
    }

    fn validate_peer_ranges(&self) -> Result<()> {
        if !self.peer_ranges.is_empty() && !self.global.listen {
            bail!("[[peer_ranges]] needs [global].listen = true: a dynamic peer only ever connects in");
        }
        let mut names = std::collections::HashSet::new();
        let mut networks: Vec<(&str, IpNet)> = Vec::new();
        for range in &self.peer_ranges {
            if range.name.is_empty() {
                bail!("[[peer_ranges]] {} needs a name", range.prefix);
            }
            if !names.insert(range.name.as_str()) {
                bail!("duplicate peer range name {}", range.name);
            }
            let network = range.network()?;
            if range.remote_as == 0 {
                bail!("peer range {} has invalid remote_as 0", range.name);
            }
            if range.hold_time_secs != 0 && range.hold_time_secs < 3 {
                bail!(
                    "peer range {} has invalid hold_time_secs {}; must be 0 or >=3",
                    range.name,
                    range.hold_time_secs
                );
            }
            if range.max_peers == 0 {
                bail!(
                    "peer range {} has invalid max_peers 0; must be >= 1",
                    range.name
                );
            }
            validate_auth(
                &format!("peer range {}", range.name),
                range.password.as_deref(),
                &range.tcp_ao_keys,
            )?;
            // An inbound connection could otherwise belong to either range.
            if let Some((other, _)) = networks
                .iter()
                .find(|(_, other)| other.contains(&network) || network.contains(other))
            {
                bail!(
                    "peer ranges {other} and {} overlap; a connection has to belong to one range",
                    range.name
                );
            }
            networks.push((&range.name, network));
            if range.password.is_some() || !range.tcp_ao_keys.is_empty() {
                // The kernel looks a key up by the connection's address, so
                // the range's prefix key would also cover this peer: Linux
                // TCP-MD5 picks the longest matching key, and TCP-AO refuses
                // a second key whose KeyIDs overlap (RFC 5925 s3.1).
                if let Some(peer) = self.peers.iter().find(|peer| {
                    peer.enabled
                        && peer
                            .address
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|address| network.contains(&address.to_canonical()))
                }) {
                    bail!(
                        "peer {} lies inside peer range {} ({}), which authenticates; the range's key would apply to that peer's connections too, so move the peer out of the range or drop the range's authentication",
                        peer.address,
                        range.name,
                        network
                    );
                }
            }
        }
        // TABLE_DUMP_V2 numbers a RIB snapshot's peers with 16 bits.
        let most_peers = self.peers.iter().filter(|peer| peer.enabled).count() as u64
            + self
                .peer_ranges
                .iter()
                .map(|range| u64::from(range.max_peers))
                .sum::<u64>();
        if most_peers > u64::from(u16::MAX) {
            bail!(
                "the enabled peers plus every peer range's max_peers come to {most_peers}, over the {} peers a TABLE_DUMP_V2 RIB snapshot can hold",
                u16::MAX
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalConfig {
    pub asn: u32,
    pub router_id: String,
    #[serde(default = "default_listen")]
    pub listen: bool,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_control_socket")]
    pub control_socket: PathBuf,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

fn default_listen() -> bool {
    true
}

fn default_listen_addr() -> String {
    "0.0.0.0:179".to_string()
}

fn default_control_socket() -> PathBuf {
    PathBuf::from("/tmp/focld.sock")
}

fn default_log_level() -> String {
    "info".to_string()
}

/// One `[[peers]]` table. An unknown key is an error: a misspelled `password`
/// or `tcp_ao_keys` would otherwise leave the peer without the authentication
/// its config asks for.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    pub address: String,
    pub remote_as: u32,
    #[serde(default)]
    pub local_as: Option<u32>,
    #[serde(default = "default_hold_time")]
    pub hold_time_secs: u16,
    #[serde(default = "default_connect_retry")]
    pub connect_retry_secs: u16,
    #[serde(default = "default_remote_port")]
    pub remote_port: u16,
    #[serde(default)]
    pub local_address: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub passive: bool,
    #[serde(default = "default_true")]
    pub route_refresh: bool,
    #[serde(default)]
    pub name: Option<String>,
    /// TCP-MD5 (RFC 2385) password. Mutually exclusive with `tcp_ao_keys`.
    #[serde(default)]
    pub password: Option<String>,
    /// TCP-AO (RFC 5925) master key tuples. Mutually exclusive with
    /// `password`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_ao_keys: Vec<TcpAoKeyConfig>,
}

/// Stands in for a secret in `Debug` output.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Leaves the TCP-MD5 password out, so a peer can end up in a log or a panic
/// message. The destructuring makes a new field a compile error here rather
/// than a field that silently goes unprinted.
impl fmt::Debug for PeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            address,
            remote_as,
            local_as,
            hold_time_secs,
            connect_retry_secs,
            remote_port,
            local_address,
            enabled,
            passive,
            route_refresh,
            name,
            password,
            tcp_ao_keys,
        } = self;
        f.debug_struct("PeerConfig")
            .field("address", address)
            .field("remote_as", remote_as)
            .field("local_as", local_as)
            .field("hold_time_secs", hold_time_secs)
            .field("connect_retry_secs", connect_retry_secs)
            .field("remote_port", remote_port)
            .field("local_address", local_address)
            .field("enabled", enabled)
            .field("passive", passive)
            .field("route_refresh", route_refresh)
            .field("name", name)
            .field("password", &password.as_ref().map(|_| Redacted))
            .field("tcp_ao_keys", tcp_ao_keys)
            .finish()
    }
}

/// One `[[peer_ranges]]` table: focld accepts a BGP session from any address
/// inside `prefix` and creates the peer when it connects (a dynamic peer),
/// and forgets it once the session ends. Those sessions are always passive.
/// An unknown key is an error, as for `[[peers]]`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRangeConfig {
    /// Shown as the `range` of each of its peers in `focl peer list`.
    pub name: String,
    /// A network address, as in `2001:db8:100::/64`.
    pub prefix: String,
    pub remote_as: u32,
    #[serde(default)]
    pub local_as: Option<u32>,
    /// How many peers of this range can hold a session at once.
    #[serde(default = "default_max_peers")]
    pub max_peers: u32,
    #[serde(default = "default_hold_time")]
    pub hold_time_secs: u16,
    #[serde(default = "default_true")]
    pub route_refresh: bool,
    /// TCP-MD5 (RFC 2385) password. Mutually exclusive with `tcp_ao_keys`.
    #[serde(default)]
    pub password: Option<String>,
    /// TCP-AO (RFC 5925) master key tuples. Mutually exclusive with
    /// `password`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_ao_keys: Vec<TcpAoKeyConfig>,
}

impl PeerRangeConfig {
    /// The range's prefix. Has to be the network address: TCP-AO refuses a
    /// prefix key with host bits set. A v4-mapped prefix is refused, as an
    /// accepted IPv4 connection is matched in its IPv4 form.
    pub fn network(&self) -> Result<IpNet> {
        let network = self.prefix.parse::<IpNet>().with_context(|| {
            format!(
                "peer range {} has an invalid prefix {}; expected an IP prefix such as 2001:db8::/64",
                self.name, self.prefix
            )
        })?;
        if network != network.trunc() {
            bail!(
                "peer range {} prefix {} has host bits set; did you mean {}?",
                self.name,
                self.prefix,
                network.trunc()
            );
        }
        if let IpNet::V6(v6) = network {
            if v6.prefix_len() >= 96 && v6.network().to_ipv4_mapped().is_some() {
                bail!(
                    "peer range {} prefix {} is v4-mapped; write it as an IPv4 prefix",
                    self.name,
                    self.prefix
                );
            }
        }
        Ok(network)
    }

    /// The settings of the dynamic peer at `address`. It is passive, and it
    /// carries none of the range's secrets: they stay on the range, whose key
    /// the listener holds and checks before a session starts.
    pub fn peer_config(&self, address: String) -> PeerConfig {
        PeerConfig {
            address,
            remote_as: self.remote_as,
            local_as: self.local_as,
            hold_time_secs: self.hold_time_secs,
            connect_retry_secs: default_connect_retry(),
            remote_port: default_remote_port(),
            local_address: None,
            enabled: true,
            passive: true,
            route_refresh: self.route_refresh,
            name: None,
            password: None,
            tcp_ao_keys: Vec::new(),
        }
    }
}

/// Leaves the TCP-MD5 password out, like `PeerConfig`'s `Debug`.
impl fmt::Debug for PeerRangeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            prefix,
            remote_as,
            local_as,
            max_peers,
            hold_time_secs,
            route_refresh,
            password,
            tcp_ao_keys,
        } = self;
        f.debug_struct("PeerRangeConfig")
            .field("name", name)
            .field("prefix", prefix)
            .field("remote_as", remote_as)
            .field("local_as", local_as)
            .field("max_peers", max_peers)
            .field("hold_time_secs", hold_time_secs)
            .field("route_refresh", route_refresh)
            .field("password", &password.as_ref().map(|_| Redacted))
            .field("tcp_ao_keys", tcp_ao_keys)
            .finish()
    }
}

/// FRR's default `bgp listen limit`.
fn default_max_peers() -> u32 {
    100
}

/// The longest TCP-MD5 password or TCP-AO secret the Linux kernel accepts.
pub const TCP_AUTH_MAX_KEY_LEN: usize = 80;

/// One TCP-AO master key tuple (RFC 5925 s3.1). `send_id` goes into the KeyID
/// of outgoing segments and has to equal the peer's `recv_id`, and vice versa.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpAoKeyConfig {
    pub send_id: u8,
    pub recv_id: u8,
    pub algorithm: TcpAoAlgorithm,
    pub secret: String,
    /// On a connection focl opens: sign outgoing segments with this key and
    /// ask the peer to do the same, the first key when no key sets it. On a
    /// connection the peer opens its SYN picks both keys, and this only
    /// decides whether focl warns about the ones it picked.
    #[serde(default)]
    pub current: bool,
}

/// Leaves the secret out, so a key can end up in a log or a panic message.
impl fmt::Debug for TcpAoKeyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            send_id,
            recv_id,
            algorithm,
            secret: _,
            current,
        } = self;
        f.debug_struct("TcpAoKeyConfig")
            .field("send_id", send_id)
            .field("recv_id", recv_id)
            .field("algorithm", algorithm)
            .field("secret", &Redacted)
            .field("current", current)
            .finish()
    }
}

/// The RFC 5926 MAC algorithms, both with a 96-bit MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TcpAoAlgorithm {
    #[serde(rename = "hmac-sha1-96")]
    HmacSha1_96,
    #[serde(rename = "aes-128-cmac-96")]
    Aes128Cmac96,
}

fn validate_peer_auth(peer: &PeerConfig) -> Result<()> {
    // Sessions are keyed by a literal address: the active path parses the peer
    // address, the listener matches inbound connections against it, and both
    // kernel authentication options are keyed by address.
    if peer.address.parse::<std::net::IpAddr>().is_err() {
        bail!("peer {} needs a literal IP address", peer.address);
    }
    validate_auth(
        &format!("peer {}", peer.address),
        peer.password.as_deref(),
        &peer.tcp_ao_keys,
    )
}

/// The authentication rules shared by `[[peers]]` and `[[peer_ranges]]`.
/// `owner` names the table in errors.
fn validate_auth(
    owner: &str,
    password: Option<&str>,
    tcp_ao_keys: &[TcpAoKeyConfig],
) -> Result<()> {
    if let Some(password) = password {
        if password.is_empty() || password.len() > TCP_AUTH_MAX_KEY_LEN {
            bail!("{owner} has an invalid password; must be 1-{TCP_AUTH_MAX_KEY_LEN} bytes");
        }
    }
    if tcp_ao_keys.is_empty() {
        return Ok(());
    }
    if password.is_some() {
        bail!("{owner} sets both password (TCP-MD5) and tcp_ao_keys (TCP-AO); pick one");
    }
    let mut send_ids = std::collections::HashSet::new();
    let mut recv_ids = std::collections::HashSet::new();
    for key in tcp_ao_keys {
        if key.secret.is_empty() || key.secret.len() > TCP_AUTH_MAX_KEY_LEN {
            bail!(
                "{owner} has a TCP-AO key (send_id {}) with an invalid secret; must be 1-{TCP_AUTH_MAX_KEY_LEN} bytes",
                key.send_id
            );
        }
        // RFC 5925 s3.1: a KeyID has to identify a single MKT per direction.
        if !send_ids.insert(key.send_id) {
            bail!("{owner} has duplicate TCP-AO send_id {}", key.send_id);
        }
        if !recv_ids.insert(key.recv_id) {
            bail!("{owner} has duplicate TCP-AO recv_id {}", key.recv_id);
        }
    }
    if tcp_ao_keys.iter().filter(|key| key.current).count() > 1 {
        bail!("{owner} marks more than one TCP-AO key as current");
    }
    Ok(())
}

fn default_true() -> bool {
    true
}

fn default_hold_time() -> u16 {
    90
}

fn default_connect_retry() -> u16 {
    5
}

fn default_remote_port() -> u16 {
    179
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrefixConfig {
    pub network: String,
    #[serde(default)]
    pub next_hop: Option<String>,
    /// Attaches attribute 255 (reserved for development, RFC 2042) to this
    /// prefix's announcements, carrying a BGPKIT clock payload, re-announced
    /// every N seconds. Absent = no attribute.
    #[serde(default)]
    pub dev_attr255_interval_secs: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_collector_id")]
    pub collector_id: String,
    #[serde(default)]
    pub layout_profile: LayoutProfile,
    #[serde(default = "default_updates_interval")]
    pub updates_interval_secs: u32,
    #[serde(default = "default_ribs_interval")]
    pub ribs_interval_secs: u32,
    #[serde(default)]
    pub compression: CompressionKind,
    #[serde(default = "default_archive_root")]
    pub root: PathBuf,
    #[serde(default = "default_archive_tmp_root")]
    pub tmp_root: PathBuf,
    #[serde(default = "default_true")]
    pub fsync_on_rotate: bool,
    #[serde(default = "default_true")]
    pub include_peer_state_records: bool,
    #[serde(default)]
    pub rib_source: RibSource,
    #[serde(default)]
    pub custom_templates: Option<CustomLayoutTemplates>,
    #[serde(default)]
    pub destinations: Vec<ArchiveDestinationConfig>,
}

impl Default for ArchiveConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            collector_id: default_collector_id(),
            layout_profile: LayoutProfile::RouteViews,
            updates_interval_secs: default_updates_interval(),
            ribs_interval_secs: default_ribs_interval(),
            compression: CompressionKind::Gzip,
            root: default_archive_root(),
            tmp_root: default_archive_tmp_root(),
            fsync_on_rotate: true,
            include_peer_state_records: true,
            rib_source: RibSource::AdjRibIn,
            custom_templates: None,
            destinations: vec![ArchiveDestinationConfig {
                destination_type: DestinationType::Local,
                mode: DestinationMode::Primary,
                path: Some(default_archive_root()),
                required: Some(true),
                endpoint: None,
                bucket: None,
                prefix: None,
                upload_concurrency: Some(4),
                retry_backoff_secs: Some(5),
                max_retries: Some(0),
                region: None,
                access_key_id: None,
                secret_access_key: None,
                session_token: None,
            }],
        }
    }
}

impl ArchiveConfig {
    pub fn validate(&self) -> Result<()> {
        validate_collector_id(&self.collector_id)?;
        if self.layout_profile == LayoutProfile::Custom {
            let templates = self
                .custom_templates
                .as_ref()
                .context("[archive].layout_profile=custom requires [archive.custom_templates]")?;
            templates.validate()?;
        }

        if !self.enabled {
            return Ok(());
        }

        if self.updates_interval_secs == 0 || 3600 % self.updates_interval_secs != 0 {
            bail!(
                "[archive].updates_interval_secs must be >0 and divide 3600, got {}",
                self.updates_interval_secs
            );
        }

        if self.ribs_interval_secs == 0
            || !self
                .ribs_interval_secs
                .is_multiple_of(self.updates_interval_secs)
        {
            bail!(
                "[archive].ribs_interval_secs must be >0 and a multiple of updates_interval_secs"
            );
        }

        if self.destinations.is_empty() {
            bail!("[archive].destinations must include at least one destination");
        }

        let primary_count = self
            .destinations
            .iter()
            .filter(|d| d.mode == DestinationMode::Primary)
            .count();

        if primary_count == 0 {
            bail!("[archive].destinations must include at least one mode=primary destination");
        }

        for destination in &self.destinations {
            destination.validate()?;
        }

        Ok(())
    }
}

fn default_collector_id() -> String {
    "focl01".to_string()
}

fn default_updates_interval() -> u32 {
    900
}

fn default_ribs_interval() -> u32 {
    7200
}

fn default_archive_root() -> PathBuf {
    PathBuf::from("/var/lib/focld/archive")
}

fn default_archive_tmp_root() -> PathBuf {
    PathBuf::from("/var/lib/focld/archive/.tmp")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum LayoutProfile {
    #[serde(rename = "routeviews", alias = "route_views")]
    #[default]
    RouteViews,
    #[serde(rename = "ris")]
    Ris,
    #[serde(rename = "custom")]
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomLayoutTemplates {
    pub updates: String,
    pub ribs: String,
}

impl CustomLayoutTemplates {
    pub fn validate(&self) -> Result<()> {
        for (name, value) in [("updates", &self.updates), ("ribs", &self.ribs)] {
            validate_relative_template(value).with_context(|| {
                format!("[archive.custom_templates].{name} must be a safe relative path")
            })?;
            if !value.contains("{collector}") {
                bail!(
                    "[archive.custom_templates].{} must contain {{collector}} token",
                    name
                );
            }
            if !value.contains("{yyyymmdd}") || !value.contains("{hhmm}") {
                bail!(
                    "[archive.custom_templates].{} must contain {{yyyymmdd}} and {{hhmm}} tokens",
                    name
                );
            }
        }
        Ok(())
    }
}

fn validate_collector_id(collector_id: &str) -> Result<()> {
    let bytes = collector_id.as_bytes();
    let valid = (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        bail!("[archive].collector_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$");
    }
    Ok(())
}

pub(crate) fn validate_relative_template(template: &str) -> Result<()> {
    let bytes = template.as_bytes();
    let has_drive_prefix = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if template.starts_with('/') || template.starts_with('\\') || has_drive_prefix {
        bail!("template must not be absolute");
    }
    if template.contains('\\') {
        bail!("template must not contain backslashes");
    }
    if template.chars().any(char::is_control) {
        bail!("template must not contain control characters");
    }
    if template.split('/').any(|component| component.is_empty()) {
        bail!("template must not contain empty path components");
    }
    if template.split('/').any(|component| component == "..") {
        bail!("template must not contain parent path components");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CompressionKind {
    #[default]
    Gzip,
    Bzip2,
    Zstd,
}

impl CompressionKind {
    pub fn extension(self) -> &'static str {
        match self {
            CompressionKind::Gzip => "gz",
            CompressionKind::Bzip2 => "bz2",
            CompressionKind::Zstd => "zst",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RibSource {
    #[default]
    AdjRibIn,
    LocRib,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ArchiveDestinationConfig {
    #[serde(rename = "type")]
    pub destination_type: DestinationType,
    pub mode: DestinationMode,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub required: Option<bool>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub upload_concurrency: Option<usize>,
    #[serde(default)]
    pub retry_backoff_secs: Option<u64>,
    #[serde(default)]
    pub max_retries: Option<u32>,
    #[serde(default)]
    pub region: Option<String>,
    // TODO: deprecate `access_key_id`, `secret_access_key` and
    // `session_token`. Nothing has ever read them: the replicator builds its
    // S3 client from the default AWS credential chain (environment, profile,
    // instance role), so setting them here has no effect. Warn at load when
    // one is set, then drop them.
    #[serde(default)]
    pub access_key_id: Option<String>,
    #[serde(default)]
    pub secret_access_key: Option<String>,
    #[serde(default)]
    pub session_token: Option<String>,
}

/// Leaves the S3 secret access key and session token out, so a destination
/// can end up in a log or a panic message. The access key id stays: it names
/// the credential in use and is no secret, as every signed request carries it
/// in clear.
impl fmt::Debug for ArchiveDestinationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            destination_type,
            mode,
            path,
            required,
            endpoint,
            bucket,
            prefix,
            upload_concurrency,
            retry_backoff_secs,
            max_retries,
            region,
            access_key_id,
            secret_access_key,
            session_token,
        } = self;
        f.debug_struct("ArchiveDestinationConfig")
            .field("destination_type", destination_type)
            .field("mode", mode)
            .field("path", path)
            .field("required", required)
            .field("endpoint", endpoint)
            .field("bucket", bucket)
            .field("prefix", prefix)
            .field("upload_concurrency", upload_concurrency)
            .field("retry_backoff_secs", retry_backoff_secs)
            .field("max_retries", max_retries)
            .field("region", region)
            .field("access_key_id", access_key_id)
            .field(
                "secret_access_key",
                &secret_access_key.as_ref().map(|_| Redacted),
            )
            .field("session_token", &session_token.as_ref().map(|_| Redacted))
            .finish()
    }
}

impl ArchiveDestinationConfig {
    pub fn validate(&self) -> Result<()> {
        match self.destination_type {
            DestinationType::Local => {
                if self.path.is_none() {
                    bail!("archive destination type=local requires path");
                }
            }
            DestinationType::S3 => {
                if self.endpoint.is_none() || self.bucket.is_none() {
                    bail!("archive destination type=s3 requires endpoint and bucket");
                }
            }
        }
        Ok(())
    }

    pub fn retry_backoff_secs(&self) -> u64 {
        self.retry_backoff_secs.unwrap_or(5)
    }

    pub fn max_retries(&self) -> u32 {
        self.max_retries.unwrap_or(0)
    }

    pub fn upload_concurrency(&self) -> usize {
        self.upload_concurrency.unwrap_or(4)
    }

    pub fn destination_key(&self) -> String {
        match self.destination_type {
            DestinationType::Local => format!(
                "local:{}",
                self.path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<missing>".to_string())
            ),
            DestinationType::S3 => format!(
                "s3:{}:{}",
                self.endpoint.as_deref().unwrap_or("<missing>"),
                self.bucket.as_deref().unwrap_or("<missing>")
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DestinationType {
    Local,
    S3,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DestinationMode {
    Primary,
    AsyncReplica,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_archive_defaults() {
        let cfg = ArchiveConfig {
            enabled: true,
            ..ArchiveConfig::default()
        };
        cfg.validate()
            .expect("default archive config should validate");
    }

    #[test]
    fn rejects_non_dividing_updates_interval() {
        let cfg = ArchiveConfig {
            enabled: true,
            updates_interval_secs: 1000,
            ..ArchiveConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_custom_without_templates() {
        let cfg = ArchiveConfig {
            enabled: true,
            layout_profile: LayoutProfile::Custom,
            custom_templates: None,
            ..ArchiveConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn parses_routeviews_layout_profile_literal() {
        let raw = r#"
[global]
asn = 65001
router_id = "192.0.2.1"

[archive]
enabled = true
layout_profile = "routeviews"
"#;

        let cfg: FoclConfig = toml::from_str(raw).expect("toml should parse");
        assert_eq!(cfg.archive.layout_profile, LayoutProfile::RouteViews);
    }

    #[test]
    fn prefix_config_roundtrips_dev_attr255_interval() {
        let raw = r#"
[global]
asn = 65001
router_id = "192.0.2.1"

[[prefixes]]
network = "2001:db8::/48"
dev_attr255_interval_secs = 1800

[[prefixes]]
network = "192.0.2.0/24"
"#;
        let cfg: FoclConfig = toml::from_str(raw).expect("toml should parse");
        assert_eq!(cfg.prefixes[0].dev_attr255_interval_secs, Some(1800));
        assert_eq!(cfg.prefixes[1].dev_attr255_interval_secs, None);

        let encoded = toml::to_string(&cfg).expect("config should serialize");
        let reparsed: FoclConfig = toml::from_str(&encoded).expect("roundtrip should parse");
        assert_eq!(reparsed.prefixes[0].dev_attr255_interval_secs, Some(1800));
        assert_eq!(reparsed.prefixes[1].dev_attr255_interval_secs, None);
    }

    #[test]
    fn rejects_zero_dev_attr255_interval() {
        let raw = r#"
[global]
asn = 65001
router_id = "192.0.2.1"

[[prefixes]]
network = "192.0.2.0/24"
dev_attr255_interval_secs = 0
"#;
        let cfg: FoclConfig = toml::from_str(raw).expect("toml should parse");
        let error = cfg
            .validate()
            .expect_err("a zero refresh interval must be rejected");
        assert!(
            error
                .to_string()
                .contains("dev_attr255_interval_secs; must be > 0"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rejects_absolute_custom_template() {
        let templates = CustomLayoutTemplates {
            updates: "/{collector}/updates.{yyyymmdd}.{hhmm}.{ext}".to_string(),
            ribs: "{collector}/ribs.{yyyymmdd}.{hhmm}.{ext}".to_string(),
        };
        assert!(templates.validate().is_err());
    }

    #[test]
    fn rejects_parent_traversal_in_custom_template() {
        let templates = CustomLayoutTemplates {
            updates: "{collector}/../updates.{yyyymmdd}.{hhmm}.{ext}".to_string(),
            ribs: "{collector}/ribs.{yyyymmdd}.{hhmm}.{ext}".to_string(),
        };
        assert!(templates.validate().is_err());
    }

    #[test]
    fn rejects_collector_id_with_slash() {
        let cfg = ArchiveConfig {
            collector_id: "focl/01".to_string(),
            ..ArchiveConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn valid_custom_template_still_passes() {
        let templates = CustomLayoutTemplates {
            updates: "{collector}/{yyyy}/updates.{yyyymmdd}.{hhmm}.{ext}".to_string(),
            ribs: "{collector}/{yyyy}/ribs.{yyyymmdd}.{hhmm}.{ext}".to_string(),
        };
        templates.validate().expect("safe template should validate");
    }

    const TCP_AO_PEER: &str = r#"
[global]
asn = 65001
router_id = "192.0.2.1"

[[peers]]
address = "192.0.2.2"
remote_as = 65002

[[peers.tcp_ao_keys]]
send_id = 1
recv_id = 2
algorithm = "hmac-sha1-96"
secret = "first"

[[peers.tcp_ao_keys]]
send_id = 3
recv_id = 4
algorithm = "aes-128-cmac-96"
secret = "second"
current = true
"#;

    fn tcp_ao_config() -> FoclConfig {
        toml::from_str(TCP_AO_PEER).expect("toml should parse")
    }

    fn validation_error(cfg: &FoclConfig) -> String {
        cfg.validate()
            .expect_err("config should be rejected")
            .to_string()
    }

    #[test]
    fn parses_and_roundtrips_tcp_ao_keys() {
        let cfg = tcp_ao_config();
        cfg.validate().expect("TCP-AO peer should validate");
        let keys = &cfg.peers[0].tcp_ao_keys;
        assert_eq!(
            keys[0],
            TcpAoKeyConfig {
                send_id: 1,
                recv_id: 2,
                algorithm: TcpAoAlgorithm::HmacSha1_96,
                secret: "first".to_string(),
                current: false,
            }
        );
        assert_eq!(keys[1].algorithm, TcpAoAlgorithm::Aes128Cmac96);
        assert!(keys[1].current);

        let encoded = toml::to_string(&cfg).expect("config should serialize");
        let reparsed: FoclConfig = toml::from_str(&encoded).expect("roundtrip should parse");
        assert_eq!(reparsed.peers[0].tcp_ao_keys, *keys);
    }

    #[test]
    fn debug_output_leaves_out_the_tcp_ao_secret() {
        let cfg = tcp_ao_config();
        let printed = format!("{:?}", cfg.peers[0]);
        assert!(printed.contains("send_id: 1"), "{printed}");
        assert!(printed.contains("secret: <redacted>"), "{printed}");
        assert!(!printed.contains("first"), "{printed}");
        assert!(!printed.contains("second"), "{printed}");
    }

    #[test]
    fn debug_output_leaves_out_the_md5_password() {
        let mut cfg = tcp_ao_config();
        let peer = &mut cfg.peers[0];
        peer.tcp_ao_keys.clear();
        assert!(format!("{peer:?}").contains("password: None"));

        peer.password = Some("md5-password".to_string());
        let printed = format!("{cfg:?}");
        assert!(printed.contains("address: \"192.0.2.2\""), "{printed}");
        assert!(printed.contains("password: Some(<redacted>)"), "{printed}");
        assert!(!printed.contains("md5-password"), "{printed}");
    }

    #[test]
    fn debug_output_leaves_out_the_s3_secrets() {
        let mut cfg = tcp_ao_config();
        let destination = &mut cfg.archive.destinations[0];
        assert!(format!("{destination:?}").contains("secret_access_key: None"));

        destination.access_key_id = Some("AKIDEXAMPLE".to_string());
        destination.secret_access_key = Some("s3-secret".to_string());
        destination.session_token = Some("s3-token".to_string());
        let printed = format!("{cfg:?}");
        assert!(
            printed.contains("access_key_id: Some(\"AKIDEXAMPLE\")"),
            "{printed}"
        );
        assert!(
            printed.contains("secret_access_key: Some(<redacted>)"),
            "{printed}"
        );
        assert!(
            printed.contains("session_token: Some(<redacted>)"),
            "{printed}"
        );
        assert!(!printed.contains("s3-secret"), "{printed}");
        assert!(!printed.contains("s3-token"), "{printed}");
    }

    #[test]
    fn rejects_unknown_tcp_ao_algorithm() {
        let raw = TCP_AO_PEER.replace("aes-128-cmac-96", "hmac-md5");
        assert!(toml::from_str::<FoclConfig>(&raw).is_err());
    }

    /// A typo must not quietly drop a key's `current` mark, or the keys
    /// (and with them the peer's authentication) altogether.
    #[test]
    fn rejects_unknown_peer_and_tcp_ao_key_fields() {
        let parse_error = |raw: &str| {
            toml::from_str::<FoclConfig>(raw)
                .expect_err("an unknown field should be rejected")
                .to_string()
        };

        let error = parse_error(&TCP_AO_PEER.replace("current = true", "currnet = true"));
        assert!(error.contains("unknown field `currnet`"), "{error}");

        let error =
            parse_error(&TCP_AO_PEER.replace("[[peers.tcp_ao_keys]]", "[[peers.tcp_ao_key]]"));
        assert!(error.contains("unknown field `tcp_ao_key`"), "{error}");

        let error = parse_error(
            &TCP_AO_PEER.replace("remote_as = 65002", "remote_as = 65002\npasswrod = \"md5\""),
        );
        assert!(error.contains("unknown field `passwrod`"), "{error}");
    }

    #[test]
    fn shipped_example_configs_still_parse_and_validate() {
        for (name, raw) in [
            ("focl.toml", include_str!("../../focl.toml")),
            (
                "focl-vultr-example.toml",
                include_str!("../../focl-vultr-example.toml"),
            ),
            (
                "scripts/interop/focl-interop.toml",
                include_str!("../../scripts/interop/focl-interop.toml"),
            ),
            (
                "scripts/interop/focl-interop-md5.toml",
                include_str!("../../scripts/interop/focl-interop-md5.toml"),
            ),
        ] {
            let cfg: FoclConfig =
                toml::from_str(raw).unwrap_or_else(|error| panic!("{name}: {error}"));
            cfg.validate()
                .unwrap_or_else(|error| panic!("{name}: {error:#}"));
        }
    }

    #[test]
    fn rejects_password_together_with_tcp_ao_keys() {
        let mut cfg = tcp_ao_config();
        cfg.peers[0].password = Some("md5".to_string());
        assert!(validation_error(&cfg).contains("pick one"));
    }

    #[test]
    fn rejects_a_hostname_peer() {
        let mut cfg = tcp_ao_config();
        cfg.peers[0].address = "router.example".to_string();
        assert!(validation_error(&cfg).contains("literal IP address"));

        // The same rule applies to a peer with no authentication at all.
        let mut cfg = tcp_ao_config();
        cfg.peers[0].tcp_ao_keys.clear();
        cfg.peers[0].address = "router.example".to_string();
        assert!(validation_error(&cfg).contains("literal IP address"));
    }

    #[test]
    fn rejects_two_spellings_of_one_peer_address() {
        let mut cfg = tcp_ao_config();
        cfg.peers[0].address = "192.0.2.1".to_string();
        let mut alias = cfg.peers[0].clone();
        alias.address = "::ffff:192.0.2.1".to_string();
        cfg.peers.push(alias);
        assert!(validation_error(&cfg).contains("same address in different spellings"));
    }

    #[test]
    fn rejects_duplicate_tcp_ao_key_ids() {
        let mut cfg = tcp_ao_config();
        cfg.peers[0].tcp_ao_keys[1].send_id = 1;
        assert!(validation_error(&cfg).contains("duplicate TCP-AO send_id 1"));

        let mut cfg = tcp_ao_config();
        cfg.peers[0].tcp_ao_keys[1].recv_id = 2;
        assert!(validation_error(&cfg).contains("duplicate TCP-AO recv_id 2"));
    }

    #[test]
    fn rejects_more_than_one_current_tcp_ao_key() {
        let mut cfg = tcp_ao_config();
        cfg.peers[0].tcp_ao_keys[0].current = true;
        assert!(validation_error(&cfg).contains("more than one TCP-AO key as current"));
    }

    #[test]
    fn rejects_empty_or_oversized_secrets_and_passwords() {
        for secret in [String::new(), "x".repeat(TCP_AUTH_MAX_KEY_LEN + 1)] {
            let mut cfg = tcp_ao_config();
            cfg.peers[0].tcp_ao_keys[0].secret = secret.clone();
            assert!(validation_error(&cfg).contains("invalid secret"));

            let mut cfg = tcp_ao_config();
            cfg.peers[0].tcp_ao_keys.clear();
            cfg.peers[0].password = Some(secret);
            assert!(validation_error(&cfg).contains("invalid password"));
        }

        let mut cfg = tcp_ao_config();
        cfg.peers[0].tcp_ao_keys[0].secret = "x".repeat(TCP_AUTH_MAX_KEY_LEN);
        cfg.validate()
            .expect("an 80-byte secret is the kernel maximum");
    }

    const PEER_RANGE: &str = r#"
[global]
asn = 65001
router_id = "192.0.2.1"

[[peers]]
address = "198.51.100.1"
remote_as = 65002

[[peer_ranges]]
name = "operator-x"
prefix = "2001:db8:100::/64"
remote_as = 64500
"#;

    fn range_config() -> FoclConfig {
        toml::from_str(PEER_RANGE).expect("toml should parse")
    }

    #[test]
    fn parses_a_peer_range_with_defaults_and_roundtrips_it() {
        let cfg = range_config();
        cfg.validate().expect("the range should validate");
        let range = &cfg.peer_ranges[0];
        assert_eq!(
            range.network().unwrap(),
            "2001:db8:100::/64".parse::<IpNet>().unwrap()
        );
        assert_eq!(range.max_peers, 100);
        assert_eq!(range.hold_time_secs, 90);
        assert!(range.route_refresh);
        assert_eq!((range.local_as, &range.password), (None, &None));

        let encoded = toml::to_string(&cfg).expect("config should serialize");
        let reparsed: FoclConfig = toml::from_str(&encoded).expect("roundtrip should parse");
        assert_eq!(reparsed.peer_ranges[0].prefix, range.prefix);

        // A config without ranges keeps working.
        assert!(tcp_ao_config().peer_ranges.is_empty());
    }

    #[test]
    fn a_dynamic_peer_takes_the_range_settings_but_not_its_secrets() {
        let mut cfg = range_config();
        let range = &mut cfg.peer_ranges[0];
        range.password = Some("range-secret".to_string());
        range.local_as = Some(65_010);
        range.hold_time_secs = 30;
        range.route_refresh = false;
        let peer = range.peer_config("2001:db8:100::7".to_string());
        assert_eq!(peer.address, "2001:db8:100::7");
        assert_eq!((peer.remote_as, peer.local_as), (64_500, Some(65_010)));
        assert_eq!(peer.hold_time_secs, 30);
        assert!(peer.passive && peer.enabled && !peer.route_refresh);
        assert!(peer.password.is_none() && peer.tcp_ao_keys.is_empty());
    }

    #[test]
    fn rejects_peer_range_prefixes_that_are_not_a_network() {
        for (prefix, expected) in [
            (
                "2001:db8:100::1/64",
                "host bits set; did you mean 2001:db8:100::/64?",
            ),
            ("2001:db8:100::", "invalid prefix"),
            ("operator.example/64", "invalid prefix"),
            (
                "::ffff:192.0.2.0/120",
                "v4-mapped; write it as an IPv4 prefix",
            ),
        ] {
            let mut cfg = range_config();
            cfg.peer_ranges[0].prefix = prefix.to_string();
            let error = validation_error(&cfg);
            assert!(error.contains(expected), "{prefix}: {error}");
        }
    }

    #[test]
    fn rejects_invalid_peer_range_settings() {
        let check = |change: &dyn Fn(&mut PeerRangeConfig), expected: &str| {
            let mut cfg = range_config();
            change(&mut cfg.peer_ranges[0]);
            let error = validation_error(&cfg);
            assert!(error.contains(expected), "{error}");
        };
        check(&|range| range.remote_as = 0, "invalid remote_as 0");
        check(&|range| range.max_peers = 0, "invalid max_peers 0");
        check(
            &|range| range.hold_time_secs = 2,
            "invalid hold_time_secs 2",
        );
        check(&|range| range.name.clear(), "needs a name");
        // The authentication rules are the ones `[[peers]]` follows.
        check(
            &|range| {
                range.password = Some("md5".to_string());
                range.tcp_ao_keys = tcp_ao_config().peers[0].tcp_ao_keys.clone();
            },
            "peer range operator-x sets both password (TCP-MD5) and tcp_ao_keys (TCP-AO); pick one",
        );
        check(
            &|range| range.password = Some("x".repeat(TCP_AUTH_MAX_KEY_LEN + 1)),
            "peer range operator-x has an invalid password",
        );
        check(
            &|range| {
                range.tcp_ao_keys = tcp_ao_config().peers[0].tcp_ao_keys.clone();
                range.tcp_ao_keys[1].send_id = 1;
            },
            "peer range operator-x has duplicate TCP-AO send_id 1",
        );
    }

    #[test]
    fn rejects_duplicate_or_overlapping_peer_ranges() {
        let mut cfg = range_config();
        let mut second = cfg.peer_ranges[0].clone();
        second.prefix = "2001:db8:200::/64".to_string();
        cfg.peer_ranges.push(second);
        assert!(validation_error(&cfg).contains("duplicate peer range name operator-x"));

        cfg.peer_ranges[1].name = "operator-y".to_string();
        cfg.validate().expect("disjoint ranges validate");

        // Either one inside the other is an overlap, whatever the order.
        for prefix in ["2001:db8:100::/80", "2001:db8::/32"] {
            cfg.peer_ranges[1].prefix = prefix.to_string();
            assert!(
                validation_error(&cfg).contains("peer ranges operator-x and operator-y overlap"),
                "{prefix}"
            );
        }
        // Families never overlap.
        cfg.peer_ranges[1].prefix = "0.0.0.0/0".to_string();
        cfg.validate().expect("an IPv4 range next to an IPv6 one");
    }

    #[test]
    fn peer_ranges_need_the_listener() {
        let mut cfg = range_config();
        cfg.global.listen = false;
        assert!(validation_error(&cfg).contains("needs [global].listen = true"));
    }

    #[test]
    fn a_configured_peer_inside_a_range_that_authenticates_is_rejected() {
        let mut cfg = range_config();
        cfg.peers[0].address = "2001:db8:100::1".to_string();
        cfg.validate()
            .expect("a configured peer inside a range without keys wins over it");

        cfg.peer_ranges[0].password = Some("range-secret".to_string());
        let error = validation_error(&cfg);
        assert!(
            error.contains("peer 2001:db8:100::1 lies inside peer range operator-x"),
            "{error}"
        );

        // Also when the peer authenticates itself, and with TCP-AO.
        cfg.peers[0].password = Some("peer-secret".to_string());
        assert!(validation_error(&cfg).contains("lies inside peer range operator-x"));
        cfg.peer_ranges[0].password = None;
        cfg.peer_ranges[0].tcp_ao_keys = tcp_ao_config().peers[0].tcp_ao_keys.clone();
        assert!(validation_error(&cfg).contains("lies inside peer range operator-x"));

        // A disabled peer has no key on the listener to collide with.
        cfg.peers[0].enabled = false;
        cfg.validate().expect("a disabled peer inside the range");

        // An IPv4 peer spelled v4-mapped is inside an IPv4 range.
        let mut cfg = range_config();
        cfg.peer_ranges[0].prefix = "192.0.2.0/24".to_string();
        cfg.peer_ranges[0].password = Some("range-secret".to_string());
        cfg.peers[0].address = "::ffff:192.0.2.9".to_string();
        assert!(validation_error(&cfg).contains("lies inside peer range operator-x"));
    }

    #[test]
    fn peer_ranges_fit_a_table_dump_v2_snapshot() {
        let mut cfg = range_config();
        cfg.peer_ranges[0].max_peers = u32::from(u16::MAX) - 1;
        cfg.validate().expect("one peer plus 65534 dynamic ones");
        cfg.peer_ranges[0].max_peers += 1;
        assert!(validation_error(&cfg).contains("come to 65536"));
    }

    #[test]
    fn rejects_unknown_peer_range_fields() {
        let error = toml::from_str::<FoclConfig>(
            &PEER_RANGE.replace("remote_as = 64500", "remote_as = 64500\npasive = true"),
        )
        .expect_err("an unknown field should be rejected")
        .to_string();
        assert!(error.contains("unknown field `pasive`"), "{error}");
    }

    #[test]
    fn debug_output_leaves_out_the_peer_range_secrets() {
        let mut cfg = range_config();
        let range = &mut cfg.peer_ranges[0];
        range.password = Some("range-md5".to_string());
        let printed = format!("{cfg:?}");
        assert!(printed.contains("name: \"operator-x\""), "{printed}");
        assert!(printed.contains("password: Some(<redacted>)"), "{printed}");
        assert!(!printed.contains("range-md5"), "{printed}");

        let range = &mut cfg.peer_ranges[0];
        range.password = None;
        range.tcp_ao_keys = tcp_ao_config().peers[0].tcp_ao_keys.clone();
        let printed = format!("{range:?}");
        assert!(printed.contains("secret: <redacted>"), "{printed}");
        assert!(
            !printed.contains("first") && !printed.contains("second"),
            "{printed}"
        );
    }
}
