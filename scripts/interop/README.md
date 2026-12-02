# GoBGP Interop Smoke Test (macOS)

This verifies:
1. `focld` establishes a BGP session with `gobgpd`.
2. `gobgpd` learns `203.0.113.0/24` from `focld`.

## Prereqs

- `gobgpd` and `gobgp` installed (default lookup: `$HOME/go/bin`).
- Rust toolchain available for `cargo run --bin focld`.

## Run

```bash
cd /Users/mingwei/Warehouse/BGPKIT/bgpkit-git/focl
scripts/interop/run_gobgp_smoke.sh
```

Expected output:

```text
Interop OK: Established + prefix 203.0.113.0/24 received by GoBGP
```

## Files

- `scripts/interop/gobgpd.toml`: GoBGP daemon config.
- `scripts/interop/focl-interop.toml`: focld interop config (non-root ports).
- `scripts/interop/run_gobgp_smoke.sh`: end-to-end smoke script.

## TCP-AO against BIRD (Linux)

`scripts/interop/run_bird_tcpao.sh` checks TCP-AO (RFC 5925) against BIRD
2.17+ or 3.1+, over loopback, in two runs: focld active with HMAC-SHA-1-96,
then BIRD active with AES-128-CMAC-96. Each run waits for an Established
session that `focl peer show` reports as `tcp_ao`, and for a route in each
direction. focld uses 127.0.0.1 and BIRD 127.0.0.2. The configs are
generated into `scripts/interop/.runtime/`. Tested with BIRD 3.4.0.

Prereqs: Linux 6.7+ with `CONFIG_TCP_AO`, and `bird`/`birdc` on `PATH` (or
`BIRD_BIN`/`BIRDC_BIN`). The ports default to 2179 (focld) and 3179 (BIRD),
overridable with `FOCL_PORT`/`BIRD_PORT`. Both run unprivileged. BIRD does
not need to be installed; an unpacked distro package works:

```bash
dnf download --destdir /tmp/bird bird
rpm2cpio /tmp/bird/bird-*.rpm | cpio -idm -D /tmp/bird/root
BIRD_BIN=/tmp/bird/root/usr/bin/bird BIRDC_BIN=/tmp/bird/root/usr/bin/birdc \
  ./scripts/interop/run_bird_tcpao.sh
```

BIRD lists focld's route as `unreachable`. That is expected: with no device
or kernel protocol, BIRD has no IGP route to resolve the next hop with.

```text
Interop OK: focld <-> BIRD over TCP-AO in both directions, both RFC 5926 algorithms
```

## Dynamic peers against BIRD (Linux)

`scripts/interop/run_bird_ranges.sh` checks `[[peer_ranges]]` against BIRD.
One BIRD runs several BGP sessions, each from its own address (127.0.0.2-4,
and ::1), the way a network's nodes dial in from one prefix. focld is
127.0.0.1. There are three runs:

1. **dual-stack**: focld listens on `[::]` with two ranges.
   * An IPv4 range `127.0.0.0/24` with `max_peers = 2` and three BIRD
     sessions. Exactly two get in, and the third stays out while BIRD keeps
     retrying.
   * An IPv6 range `::/64`, which BIRD reaches from ::1.

   The run checks routes in both directions. Once BIRD drops one of the
   admitted sessions (`birdc disable`), focld forgets that peer and the
   waiting session takes its slot.
2. **md5**: one TCP-MD5 password covers the range. Two correctly keyed
   sessions get in, and one with the wrong password stays out while the
   kernel's `TCPMD5Failure` counter rises.
3. **tcp-ao**: the same with TCP-AO keys and `TCPAOBad`. It is skipped when
   focld reports a kernel without TCP-AO.

Prereqs:
* BIRD 2.17+ or 3.1+, as for the TCP-AO script.
* `jq`, which reads `focl peer list`.
* Linux, for the extra loopback addresses.

It runs unprivileged and was tested with BIRD 3.4.0. Each BIRD session `nodeN`
listens on `BIRD_PORT + N`: BIRD shares a listening socket between the
sessions on one port, and their identical TCP-AO keys cannot share one.

The IPv6 session runs from ::1 to ::1, so BIRD's next-hop-self would equal its
neighbor's address, a NEXT_HOP BIRD refuses to send. Its IPv6 channel sets
`next hop address` to work around that.

```text
Interop OK: BIRD sessions from inside focld's peer ranges, IPv4 and IPv6, unauthenticated, TCP-MD5 and TCP-AO
```

## Useful overrides

```bash
GOBGPD_BIN=/custom/path/gobgpd \
GOBGP_BIN=/custom/path/gobgp \
GOBGP_API_HOST=127.0.0.1 \
GOBGP_API_PORT=50052 \
scripts/interop/run_gobgp_smoke.sh
```

Runtime logs are written to:

- `scripts/interop/.runtime/gobgpd.log`
- `scripts/interop/.runtime/focld.log`
