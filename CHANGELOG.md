# Changelog

All notable changes to this project will be documented in this file.

## v0.3.0 - 2026-12-03

### New features

* **Dynamic peers** - a `[[peer_ranges]]` entry (`name`, `prefix`, `remote_as`, optional `local_as`, `max_peers` defaulting to 100, `hold_time_secs`, `route_refresh`, and a `password` or `tcp_ao_keys`) makes focld accept a BGP session from any address inside the prefix, like BIRD's `neighbor range` or FRR's `bgp listen range`.
  * The connecting address becomes a passive peer of the range for as long as its session lasts. `focl peer list` and `focl peer show` report its `range`, its updates and state changes are archived like any other peer's, and the peer and its Adj-RIB-In are forgotten when the session ends.
  * A configured peer inside a range is matched as itself.
  * A connection beyond `max_peers` is dropped with a log line. A peer that has a session can always replace it.
  * A range's TCP-MD5 or TCP-AO key goes on the listening socket as a prefix key (`TCP_MD5SIG_EXT` with a prefix length, or the TCP-AO key's prefix), so the kernel verifies every address in it.
  * Config validation rejects:
    * a prefix that is not a network address, or is v4-mapped
    * overlapping ranges
    * a configured peer inside a range that authenticates, whose connections the range's key would cover
    * ranges without `listen = true`
    * more peers in all than a TABLE_DUMP_V2 snapshot can number
  * Ranges change on restart only.
  * `scripts/interop/run_bird_ranges.sh` checks ranges against BIRD: IPv4 and IPv6 ranges on a dual-stack listener, `max_peers`, and TCP-MD5 and TCP-AO prefix keys.

### Bug fixes

* **`focl peer reset` records the session it ends** - resetting a configured peer stopped its
  session without a state change, so a BMP station kept the peer's last table live and the archive
  never recorded that the session went away. The reset now records the exit before the peer starts
  over, and it is serialized with an inbound connection taking the same peer over, so neither can
  clobber or skip the other's teardown.
* **A silent connection cannot hold a dynamic peer slot** - the OPEN/KEEPALIVE exchange now runs
  under a deadline equal to the peer's or range's configured hold time (the default hold time, 90 s,
  when a peer disables the session timers). Before, a host inside a range could complete TCP and
  send nothing, holding one `max_peers` slot until the kernel closed the socket; `max_peers` such
  connections locked the whole range out.
* **A replaced session leaves nothing behind** - when an accepted connection replaces a peer's running session, focld now waits for the old session to stop and then clears its Adj-RIB-In and runtime-change handle. Before, the aborted session skipped its own cleanup, and its routes carried over into the new session.
* **`focl peer list` order** - peers are listed in address order instead of in hash map order.

## v0.2.0 - 2026-11-25

### New features

* **BMP export** - a `[bmp]` table makes `focld` dial a monitoring station and report every session it runs: Peer Up with both OPEN PDUs verbatim, every inbound UPDATE as it arrived (End-of-RIB included), a Peer Down when the session ends, and a Statistics Report on a timer as the only liveness signal BMP defines. The station role belongs to a collector such as bgpviews, so focl still does not listen for BMP and `docs/examples.md` example 1 now describes the export instead of a listener that never existed. A station that cannot keep up loses the connection rather than a frame or a BGP session; `docs/bmp-export.md` states what is deliberately not exported. Proven end to end by `scripts/lab/bmp_export.sh` against a real bgpviews archive.
* **Adj-RIB-Out export** - a station entry with `rib_out = true` sends what this daemon announced to each peer instead, one frame per peer, flagged `O` (RFC 8671) and `L` (the PDU is what was transmitted), while Peer Up, Peer Down and Statistics Reports keep `O` clear as the RFC requires. `[[bmp.stations]]` replaces the single `[bmp].station` key so each direction is its own connection, which is what a station needs in order to keep the two views apart; every path that writes an UPDATE now goes through one helper, so a station is never told about some of our announcements and not others. The lab records both directions of one session and proves by content that neither leaks into the other's archive.

* **A station that reconnects gets its tables back** - when a station connects while a peer is already established, `focld` asks that peer to resend its Adj-RIB-In (RFC 2918, one ROUTE-REFRESH per family) so the station records a baseline instead of starting from changes only. Keeping a spool of every PDU in case of a reconnect would duplicate the archive inside the daemon and would have to reach back to session start to be correct, so the table comes from the peer instead. Requests are rate limited per peer (`[bmp].redump_cooldown_secs`, default 300 s) so a station in a reconnect loop cannot pull a full table on every attempt, a peer that never negotiated route refresh is not asked, and pairing `redump_on_connect` with `rib_out` is refused because an outbound connection has no table to rebuild. `scripts/lab/bmp_export.sh` restarts the station mid-session and asserts the new session reports the full table and both End-of-RIB markers.

* **TCP-AO (RFC 5925)** - a peer can authenticate with `[[peers.tcp_ao_keys]]` (send/recv KeyID, `hmac-sha1-96` or `aes-128-cmac-96`, secret, optional `current`) instead of a TCP-MD5 `password`, on Linux 6.7+ with `CONFIG_TCP_AO`. Keys go on active sockets before `connect()` with segments without TCP-AO refused, and on the listening socket for passive peers; an accepted connection from a TCP-AO peer is verified to be TCP-AO protected before it can replace an existing session. `current` picks the signing key on a connection focl opens; on one the peer opens, the peer's SYN picks the keys and focl logs a warning when they are not the `current` ones. Config validation rejects a peer with both a password and TCP-AO keys, duplicate KeyIDs, more than one current key, and secrets or passwords outside 1-80 bytes. `focld` refuses to start when an enabled peer has TCP-AO keys and the kernel has no TCP-AO, naming the peers. `focl peer show` reports `auth_mode` (`none`, `md5` or `tcp_ao`). The socket definitions come from `linux-raw-sys` (Linux only), as `libc` has no TCP-AO yet. Keys change on restart only.
* **Real peering collector (Phase 1)** - the established session loop no longer discards UPDATEs: raw frames go to the archive and parsed prefixes fill a per-peer Adj-RIB-In that `focl rib in` reads, cleared on session end. OPEN advertises MP-BGP IPv4 and IPv6 unicast plus four-octet AS (AS_TRANS on the wire for a 4-byte local ASN) and, when configured, route refresh; peer capabilities are parsed from the raw frame with negotiated families, ASN4 and route refresh tracked per session, and the remote ASN validated including AS_TRANS resolution. A peer that negotiates no capabilities still establishes plain IPv4 unicast. IPv4 prefixes are announced with classic NLRI and NEXT_HOP, IPv6 through MP_REACH_NLRI, and an invalid non-IPv6 configured next hop is rejected instead of malformed-encoded.
* **Global passive listener** - one bind of `global.listen_addr` serves every inbound connection; a connection is matched against the configured peers before any state change (unmatched ones are dropped with a log), TCP-MD5 is enforced through per-peer keys on the listening socket, an inbound connection wins a collision with a simultaneous outbound attempt, and the active loop resumes once it ends.
* **Dual-stack archive with raw-frame passthrough (Phase 0)** - archive record types carry `IpAddr`/`IpNet` peers and prefixes, so both families share the update and RIB paths. An UPDATE is written as the original wire frame inside a `BGP4MP_MESSAGE_AS4` envelope instead of being parsed and re-encoded, preserving wire fidelity and unknown attributes. TABLE_DUMP_V2 groups IPv4 and IPv6 entries per (family, prefix) with snapshot-global sequence numbers and ADD-PATH subtypes when a path id is present. Dependencies move to `bgpkit-parser` 0.20 and `bzip2` 0.6, with a new `ipnet-trie` dependency.
* **Runtime prefix control** - `focl prefix add|remove|list` announces or withdraws an originated prefix on the running daemon without restarting it or resetting any session. The effective set is (configured `[[prefixes]]` + runtime additions) minus runtime suppressions: `prefix remove` suppresses a configured prefix (a runtime-only one is dropped), `prefix add` announces it again and clears the suppression, and `prefix list` shows each prefix as `announced`/`suppressed` with a `config`/`runtime` source. Runtime overrides are in-memory only and are never written back to the config file. Address family is inferred from the prefix, `--next-hop` defaults to the configured next hop of the same family, `--dry-run` reports what would be sent without changing state, and `--json` prints the control response.
* **`focl reload` applies the config's prefix delta** - reload re-reads the config file, announces prefixes added since the last read, withdraws removed ones, and clears runtime overrides; the response reports the delta and how many overrides were reset. Peer and archive settings still require a restart.
* **Attribute-255 clock on announcements** - a `[[prefixes]]` entry with `dev_attr255_interval_secs = N` attaches attribute 255 (reserved for development, RFC 2042) carrying a 13-byte BGPKIT clock payload (magic, version, refresh round, unix seconds) to that prefix's announcements, re-announced every N seconds. A runtime `prefix add` for a configured network keeps its clock, and an interval of 0 is rejected by config validation.

### Bug fixes

* **One peer per address** - configuration validation rejects two peers that name the same IP in different spellings (`192.0.2.1` and `::ffff:192.0.2.1`); one inbound connection could otherwise be assigned to either peer while only one of their keys was installed.
* **Listener address fallback** - `focld` falls through to the next resolved `listen_addr` when a socket cannot be created for one address, as `TcpListener::bind` does, instead of aborting startup.
* **Listener address family** - on Linux the listener reads `IPV6_V6ONLY` from the bound socket: with `bindv6only=1` an IPv4 passive peer is reported as unreachable in `focl peer show` instead of idling without a reason. Other platforms keep the previous dual-stack assumption, and their kernel authentication options bail out anyway.
* **Listener key failures stay visible** - a key that could not be installed on the listening socket is reported in `focl peer show` under `listener_key_error`, which later session errors or an established session do not clear.
* **TCPAO counters** - the README explains the counters as the kernel counts them: an unsigned segment at a socket that requires TCP-AO lands in `TCPAORequired`, while a segment carrying a TCP-AO option whose KeyID matches no installed key lands in `TCPAOKeyNotFound`.
* **Inbound peer matching** - a peer configured as an IPv4-mapped literal (`::ffff:192.0.2.1`) matches its own inbound connection again: both the configured and the remote address are canonicalized before comparing.
* **Listener key installation failures** - every key of a peer is attempted, and a peer whose listener key the kernel refused now carries that failure in `focl peer show` (`last_error`) instead of only in the startup log.
* **Peer address validation** - a peer address must be a literal IP for every authentication mode, not only for TCP-AO, because the session path and the listener already require one.
* **Interop TCP-AO probe** - `scripts/interop/run_bird_tcpao.sh` probes the socket option through `focld` instead of grepping `/proc/net/netstat`, which lists the TCPAO counters even on a kernel built without `CONFIG_TCP_AO`.
* **TCP-MD5 on active sessions** - the key is installed before `connect()` on every active session; without `local_address` it was set after the connect, so the SYN went out unsigned and a peer enforcing TCP-MD5 dropped it.
* **Dual-stack listener** - an inbound connection on a `[::]` listener is matched against IPv4 peers by its v4-mapped address, and listener keys for IPv4 peers are installed in that form; an IPv6 peer's key is no longer offered to an IPv4-only listener. A peer configured in the v4-mapped form (`::ffff:192.0.2.2`) is keyed as the IPv4 peer it is. A passive peer the listener can never accept (an IPv6 peer on an IPv4 listener, an IPv4 peer on a listener bound to one IPv6 address) gets one warning at startup and says why in `focl peer show` (`last_error`); an active peer in that position, which dials out, is no longer logged as an error.
* **Unknown peer settings are rejected** - a key that `[[peers]]` or `[[peers.tcp_ao_keys]]` does not know is a config error instead of being ignored, so a misspelled `password`, `tcp_ao_keys` or `current` cannot leave a peer without the authentication its config asks for.
* **`BgpService` validates its config** - `BgpService::new` runs `FoclConfig::validate`, so a config built in code is held to the same rules as one read by `FoclConfig::load`; a peer with both a password and TCP-AO keys was silently run with TCP-AO only.
* **TCP-MD5 on the passive listener** - the per-peer keys are installed on the listening socket (Linux `TCP_MD5SIG`) before it starts listening, because the kernel validates the digest on the SYN: without the key a signed SYN is dropped and an unsigned one is accepted. That key is the only check there is, as an accepted socket inherits it and cannot be asked whether the handshake was signed, so inbound connections from a peer whose key the listener refused are dropped instead of running unauthenticated.
* **RFC 4271 hold time** - OPEN advertises the configured hold time unchanged (0 disables the timers instead of being raised to 3), the remote OPEN's hold time is taken into account (0 on either side disables the timers, otherwise the smaller value wins), and the keepalive and hold timers are driven by that negotiated value.
* **RFC 6793 AS4_PATH fallback** - a session that did not negotiate the four-octet AS capability now carries `AS_TRANS` in AS_PATH and the real local ASN in AS4_PATH instead of a truncated 2-octet AS_PATH.
* **RFC 2918 route refresh replay** - a received ROUTE-REFRESH for a negotiated family re-sends that family's Adj-RIB-Out followed by its End-of-RIB (the hold timer reset is unchanged); a refresh for a family the session does not carry is ignored, and the RFC 7313 BoRR/EoRR subtypes are not implemented.
* **End-of-RIB for a capability-less peer** - the IPv4 End-of-RIB decision now agrees with the announcement decision, so a plain RFC 4271 peer that negotiated no capabilities gets its IPv4 marker.
* **One initial table send** - the establishment table is sent exactly once, inside the registration critical section, with the End-of-RIB markers after it; the previous pre-lock send re-sent every copy after the EoR and archived it twice.
* The TCP-MD5 and TCP-AO socket helpers are re-exported as `focl::bgp::{TcpSocketExt, TcpStreamExt, TcpAoStatus, tcp_ao_supported, tcp_ao_probe}`; `tcp_ao_supported` reports a failed probe as "no TCP-AO", while `tcp_ao_probe` returns the error.

* **RIB snapshots carry the live Adj-RIB-In.** The archive asks the speaker for its current view through a small source port that `focld` registers after both services exist, so `rib.*` segments are produced again on the configured interval: one peer index table entry per peer holding a session (with the BGP identifier from its OPEN) and one `TABLE_DUMP_V2` RIB entry per Adj-RIB-In route, with path attributes rebuilt from ORIGIN, the received AS path and the IPv4 next hop. A view without routes still writes no file, and `archive snapshot-now` serves the same view while writing a segment on the explicit request.
* **An inbound session's exit from Established is archived.** The state transition is recorded before the RIB (and the session's local address with it) is cleared, in both the active and the passive session path, so the `Established -> Active` record is no longer dropped.
* **Locally generated messages use the local BGP4MP subtype.** Our own announcements are archived as `BGP4MP_MESSAGE_AS4_LOCAL` (subtype 7) instead of `BGP4MP_MESSAGE_AS4`, so a consumer does not read them as updates received from the peer. Both directions stay archived; the received path is unchanged.
* **A ROUTE-REFRESH replay no longer waits for the mutation lock.** The replay reads the advertised state directly, because the session loop is the only drain for its own queue: a control client blocked on that full queue while holding the lock could never be unblocked. Ordering is kept by the loop itself - the state read is one view, so a mutation applied before it is inside the replay and a later one is written after it.
* **A queued manifest cannot redirect a copy.** The replication path re-reads the manifest from disk on every attempt, so its relative path is now resolved before use: absolute paths, `..` components and an empty path are refused, and a local target is asserted to stay inside the destination root.
* **Missed clock ticks are skipped.** The attribute-255 ticker no longer bursts: after a stall one refresh per clock round is dispatched instead of one per missed tick, which could fill a session queue without recovering a measurement.

### Code improvements

* Outbound route changes are dispatched to established sessions through a per-session channel, and the session loop now selects between that channel and the socket read on split read/write halves. Update encoding for both directions is shared with the establishment path (`emit_updates`).
* Session framing moved to a dedicated reader task: the session loop selects between control operations and incoming messages, and `read_exact` is no longer cancelled mid-message by an operation.
* A session is registered as a runtime-change target only after it is serving, and its negotiated address families travel with the registration, so dispatch and `--dry-run` targets name only the peers that can carry the update.
* Runtime prefix mutations are serialized with their dispatch, so two concurrent control clients cannot enqueue a withdrawal before the announcement it reverses.
* `prefix add` treats a next-hop change as a change (peers keep the old next hop until re-announced), a runtime entry shadows the configured entry for the same network, and the default next hop is taken from the config baseline only.
* A session registers for runtime changes under the same lock as its initial table send, so a mutation racing with establishment cannot leave the new session advertising a stale set. `prefix remove` reports `source: null` for a network the state never knew instead of labelling it `config`.
* Review fixes on the runtime prefix control path: `prefix remove` now also suppresses the config baseline of a configured network that carried a runtime override (previously peers got a withdrawal while the state still called the network announced), `prefix list` shows the runtime entry that is actually announced, `reload` re-announces an entry whose next hop or attribute-255 interval changed, `--dry-run` reports a next-hop change like the real mutation, provenance is read under the mutation lock, and a configured next hop that does not match the prefix family is rejected when the config is parsed.
* Socket-level acceptance tests cover the runtime path: `prefix_add`/`prefix_remove` reach an established peer on the wire (announcement, withdrawal, session stays established) and a prefix is not dispatched to a peer that did not negotiate its family.
* `focl --json` output now exits non-zero on a failed response; `--json` changes formatting only.
* Archive writers rotate on the ingestion clock only, so a record with a late or zero event timestamp stays in the current segment with its event time preserved in the MRT header, and a rollover with no routes no longer writes an empty RIB snapshot.
* The archive collector id and custom path templates are validated at config load: the id must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, templates reject absolute, backslash, control-character, empty and `..` components, and the rendered path is asserted to stay inside the archive root.

## v0.1.0 - 2026-02-21

### New features

* **Initial release of focl/focld** - A lightweight Rust-based BGP speaker built on BGPKIT libraries
  - `focld` - BGP speaker daemon for long-lived peer sessions and route exchange
  - `focl` - CLI frontend for control, inspection, and operational workflows

* **BGP Protocol Support**
  - IPv4 and IPv6 unicast support for static prefix announcements
  - Full BGP FSM implementation with proper state transitions (Idle → Connect → OpenSent → Established)
  - TCP-MD5 authentication (RFC 2385) for BGP session security on Linux
  - Active and passive peer connection modes
  - Route refresh capability negotiation
  - Configurable hold and keepalive timers
  - 4-octet ASN support

* **Configuration System**
  - TOML-based configuration with comprehensive validation
  - Per-peer configuration: AS number, timers, authentication, passive mode
  - Static prefix definitions with custom next-hop support
  - Support for multiple concurrent peers

* **Control Interface**
  - Unix Domain Socket (UDS) JSON/NDJSON protocol for CLI communication
  - CLI commands for daemon lifecycle: `start`, `stop`, `reload`
  - Peer inspection: `peer list`, `peer show`, `peer reset`
  - RIB inspection: `rib summary`, `rib in`, `rib out`

* **MRT Archival System**
  - Multiple layout profiles: RouteViews, RIPE RIS, and custom templates
  - Multiple compression formats: gzip, bzip2, zstd
  - Time-based file rotation with configurable intervals
  - SQLite-based replication queue for reliability
  - S3 and local replication destinations
  - JSON manifest sidecars with SHA256 checksums
  - Archive control commands: `archive status`, `archive rollover`, `archive snapshot`

* **Observability**
  - Structured logging with tracing
  - Configurable log levels (error, warn, info, debug, trace)
  - Peer state events and error tracking
  - Session establishment timestamps

### Testing

* Comprehensive test suite with 13+ unit tests
* GoBGP interoperability testing (basic session and MD5 authentication)
* Archive integration tests for MRT segment writing and manifest generation
* CI workflow with format checking, building, testing, and clippy linting

### Technical Details

* Built on bgpkit-parser for BGP message parsing and MRT encoding
* Async runtime using tokio with multi-threading support
* Actor-based peer isolation with independent FSM per peer
* Event-driven architecture with broadcast channels
* Platform-specific TCP-MD5 implementation using Linux socket options

### Platform Support

* **Linux**: Full feature support including TCP-MD5 authentication
* **macOS**: BGP speaker features (TCP-MD5 not supported)
* **FreeBSD**: BGP speaker features (TCP-MD5 not supported)

### Documentation

* README.md with quick start guide, configuration reference, and examples
* Example configurations: basic setup, dual-stack (IPv4/IPv6), production-style templates
* Interoperability test scripts for GoBGP
* Architecture and design documentation

### Known Limitations

* TCP-MD5 authentication requires Linux (RFC 2385 is Linux kernel-specific)
* No graceful restart capability yet
* No eBGP multihop support yet
* Policy framework not implemented (import/export filters)
* Only static prefix announcements (no dynamic routing)
