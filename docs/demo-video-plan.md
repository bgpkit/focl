# Plan: short demo video — `monocle watch` x `focl` on duck

Status: draft for Mingwei's approval (2026-09-11). Nothing in this plan has been executed on duck yet.

## 1. Objective

A 30-45s screen recording that shows a real routing change originate on BGPKIT's own
route-origin host (`duck`, AS400644) and appear seconds later in `monocle watch`
(RIPE RIS Live). Audience: BGP/operator Twitter/X + blog/site embed.

## 2. Verified facts (checked 2026-09-11, read-only)

| Item | State |
|---|---|
| `duck` | Vultr host, reachable over tailnet as `duck`, up 38d; role = route-origin only |
| Running speaker | **focld** (systemd, active since 2026-08-20, 9.5 MB RSS); BIRD stopped |
| focl config | `/etc/focl/focl.toml`: AS400644, peers `vultr-v4` (169.254.169.254) + `vultr-v6` (2001:19f0:ffff::1), both remote-as 64515, MD5 auth |
| Announced today | `192.100.82.0/24` (nh 149.28.81.209), `2620:aa:a000::/48` |
| Archive | local MRT under `/var/lib/focl/mrt`, collector id `duck` |
| RIS visibility | `192.100.82.0/24` seen by **324/324** RIS peers; `2620:aa:a000::/48` by **319/319** (RIPE Stat, 2026-09-11) |
| Services on those prefixes | none found: bgpkit.com / api / data all resolve to Cloudflare; duck listens only on 149.28.81.209, tailnet and `192.100.82.1:123` (ntpd) |
| focl CLI today | `start/stop/reload/peer/rib/archive`; **no runtime prefix control**; `reload` is a stub that answers `{"reloaded": true}` without re-reading config |
| monocle | released 1.6.0 Linux binary downloaded and verified (`/tmp/monocle`, `watch --help` OK); local target/release build is stale (1.5.0, no watch) |

## 3. Blocking gap -> focl feature work

The demo needs "announce/withdraw a prefix now, without touching sessions". Before this change that
meant editing `/etc/focl/focl.toml` and restarting focld (session flap, no withdraw path).

### F1 (core): runtime prefix control `focl prefix` — IMPLEMENTED (local, uncommitted)

Design fixed against the prior-art survey (`docs/prefix-control-prior-art.md`); closest precedents are
OpenBGPD `bgpctl network add|delete` and GoBGP `gobgp global rib add|del`.

Shipped surface:

```console
$ focl prefix list
NETWORK          FAMILY  STATUS      SOURCE   NEXT HOP
198.51.100.0/24  v4      announced   config   10.0.0.1
$ focl prefix add 192.0.2.0/24          # announce now, no session reset
announced 192.0.2.0/24 (v4) to 1 established peer(s): 127.0.0.1
$ focl prefix remove 198.51.100.0/24    # suppress a configured prefix
withdrew 198.51.100.0/24 (v4) to 1 established peer(s): 127.0.0.1
$ focl prefix add 192.0.2.0/24 --dry-run
dry-run: would announce 192.0.2.0/24 (v4) to 1 established peer(s): 127.0.0.1
```

Semantics as built:

- Effective set = (configured `[[prefixes]]` + runtime additions) - runtime suppressions.
  `prefix remove` on a configured prefix suppresses it and sends the withdraw; on a runtime-only
  prefix it drops it. `prefix add` re-announces and clears the suppression. `prefix list` shows
  `announced`/`suppressed` with a `config`/`runtime` source.
- Runtime overrides are in-memory only (never written back to the config), matching GoBGP's RIB and
  OpenBGPD's dynamically added networks; `reload` (F2) resets them.
- Address family is inferred from the prefix (deliberate deviation from GoBGP's `-a` flag, which
  rejects a mismatched family). `--next-hop` defaults to the configured next hop of the same family;
  a mismatched family is rejected before any session write.
- Global scope only: no `--peer` flag until an export-policy framework exists (GoBGP and OpenBGPD
  also restrict runtime injection to the originated set).
- One ack line per command, `--json` for the raw response, `--dry-run` to validate and report without
  changing state, exit 0 with `no change` on a no-op.
- Transport: a per-session `mpsc` channel selected alongside the socket read (split read/write
  halves); v4 updates use NEXT_HOP / withdrawn NLRI, v6 uses MP_REACH / MP_UNREACH. Sessions are
  never reset.

Verified: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
`cargo test --all-features` (34 lib tests incl. 8 new), and a two-instance local BGP exchange where
the peer's adj-rib-in gained and lost the prefixes while both sessions stayed `established`. That
exchange also caught a real bug: `--dry-run` mutated the prefix state; fixed and covered by
`dry_run_reports_without_changing_state`.

### F2 (companion, cheap): make `reload` real — IMPLEMENTED (local, uncommitted)

`reload` re-reads the config file and applies the **prefix delta** (new -> announce,
removed -> withdraw) and clears runtime overrides, reporting the delta. Verified against a live
two-instance exchange: adding `[[prefixes]] network = "198.51.100.0/24"` to the config and running
`focl reload` returned `{"announced": ["198.51.100.0/24"], "withdrawn": ["2001:db8::/48"],
"overrides_reset": 1, "peers_notified": ["127.0.0.1"]}` and the peer's adj-rib-in matched. Peer and
archive settings still require a restart; the response says so via `"scope": "prefixes"`.

### F3 (optional, demo polish)

`focl rib out <peer>` already exists; check its output is readable enough for the video's
"before/after" shot. No code change expected.

### Gates for the feature work

`cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
`cargo test --all-features`, plus a focused test per new behavior (announce/withdraw
encoding for v4 and v6, control parsing, idempotency, family gating). CHANGELOG entry
under `## Unreleased`. Real end-to-end only on duck, after approval.

## 4. Storyboard (target 40s, one tmux window, two panes)

Layout: left pane = ssh duck (focl), right pane = scouty (monocle watch).

| Time | Left pane | Right pane / edit |
|---|---|---|
| 0:00-0:06 | `focl prefix list` shows the two real prefixes | `monocle watch --origin-asn 400644 --json` running, quiet |
| 0:06-0:20 | `focl prefix add 192.100.82.128/25` | announcements stream in from many RRCs within seconds (money shot) |
| 0:20-0:34 | `focl prefix remove 192.100.82.128/25` | withdrawals stream in |
| 0:34-0:40 | — | `monocle parse incident.mrt.bz2 \| wc -l` replay of the recorded stream (proves record/replay) |

Keep it honest: do not cut the clock to fake speed. If RIS takes 15s, either keep the wait
(real latency is the story) or speed-ramp with a visible "x4" label.

## 5. Which routing action (decision)

Constraint (Mingwei, 2026-09-11): **Vultr accepts no more-specific than /24 (v4) or /48 (v6)**,
so a more-specific demo is impossible. ARIN confirms BGPKIT holds exactly one /24
(`NET-192-100-82-0-1`, direct allocation) and one /48 (`NET6-2620-AA-A000-1`) - there is no
spare prefix to announce. The demo must withdraw + re-announce one of the two real prefixes.

| Option | Effect | Risk | Recommendation |
|---|---|---|---|
| A. withdraw + re-announce `2620:aa:a000::/48` | full v6 visibility dip and recovery; nothing is listening on the /48 today (only `2620:aa:a000::1/64` is configured on duck, no v6 service bound) | for the gap the prefix is absent from ~319 RIS peers | **=> recommended** |
| B. withdraw + re-announce `192.100.82.0/24` | same on v4 | ntpd listens on `192.100.82.1:123`; anyone using it loses time service for the gap | acceptable if the NTP endpoint is unused |
| C. A + B in one take | both families on screen | longer gap, two services | optional third take |

Keep the gap short (10-15s) and script both directions: `focl prefix remove <prefix>` then
`focl prefix add <prefix>`.

Rollback: `focl prefix add <prefix>` (identical to the re-announce step); worst case
`systemctl restart focld` re-announces from the untouched config. Sessions are never flapped
in the normal path, so `focl peer list` stays `Established` throughout.

## 6. Recording toolchain (scouty host)

Available: ffmpeg, Xvfb, apt, cargo. Installed 2026-09-11: asciinema 2.4.0, tmux 3.5a,
fonts-jetbrains-mono, agg 1.9.0.

`cargo install agg` from crates.io installs an unrelated crate that has no binaries - install the
real one from git: `cargo install --git https://github.com/asciinema/agg`.

Working pipeline (verified 2026-09-11 with a smoke cast):

```bash
asciinema rec --quiet --overwrite --command "<demo driver>" demo.cast
agg --font-family "JetBrains Mono" --font-size 16 --theme monokai --cols 100 --rows 30 demo.cast demo.gif
ffmpeg -y -i demo.gif -vf "pad=ceil(iw/2)*2:ceil(ih/2)*2" -movflags +faststart \
  -pix_fmt yuv420p demo.mp4
```

`libx264` refuses odd dimensions and agg's canvas is often odd (979x694 in the smoke run), so the
`pad` filter is required. For a 1080p-ish deliverable, add `scale=1920:-2:flags=lanczos` before the
pad filter or raise `--font-size/--cols`.

Local rehearsal driver (no real prefixes touched): `/root/demo/rehearsal.sh up|run|down` runs the
storyboard against two loopback focld instances, with the peer's adj-rib-in standing in for RIS Live.

Fallbacks: (1) `script --timing` + a Pillow frame renderer if agg is not wanted;
(2) Xvfb + xterm + `ffmpeg -f x11grab` if a "real terminal with cursor" look is preferred.

## 7. Acceptance criteria

- Feature: focused tests green; on duck, `focl prefix add` produces an UPDATE that the
  Vultr-side session accepts and `focl rib out` shows; `prefix remove` clears it; both
  reversible with no session flap (`focl peer list` shows sessions still Established).
- Video: at least ~10 distinct RRC sources visible in the captured updates for the
  announce, and the matching withdrawals; runtime <=45s; no config/password on screen;
  `monocle parse` replay count matches the live count from the recording.

## 8. Open decisions

1. Go/no-go on F1 (+F2) implementation, and whether to also land F2 in the same PR.
2. Which routing action from section 5 (recommend A, optionally A + C for a second take).
3. Output format and length (recommend MP4 40s, 1600x900, JetBrains Mono on dark).
4. Who posts it (I do not post externally without an explicit instruction).
