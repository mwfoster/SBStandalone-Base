# Architecture

The Lua applet is the supervisor and the status surface the user sees. Startup order:
1. `sbproxy`
2. `sbbase`, or `sbbase-network` with the network-music overlay
3. `sbwebserver`, or `sbwebserver-network`
4. the optional `sbvpn` and `sbupnp`

Launches do not block the Jive UI thread. The supervisor checks every service every 15 s:
- It makes five quick relaunch attempts with increasing delay, then retries every five minutes for as long as the service stays down.
- A service must stay up for five minutes before its attempt budget resets.
- The Standalone Base menu shows restart counts and offers a manual restart.

Liveness is decided by an exact `/proc/<pid>/cmdline` match. A process found by scanning `/proc` is adopted only when exactly one candidate matches. Unknown port owners are never killed.

`sbbase` is an event-driven, single-process C server using `poll()`. Its sockets, all bound exclusively to `127.0.0.1`, are:
- UDP 3483
- TCP 3483
- TCP 9000

The embedded LMS endpoint neither broadcasts nor accepts LAN clients. It owns LMS-compatible protocol state, the catalog, the Now Playing API used by Standalone Radio, alarms and sleep. Connection timers use the monotonic clock.

SNTP time synchronization lives in `applet/TimeSync.lua`.

The other services:
- `sbwebserver` serves the management UI on the LAN: HTTP on port 80 and the optional HTTPS portal on 443.
- `sbproxy` listens on loopback TCP 8765 only.

Persistent state belongs under `/mnt/storage/standalonebase`. Transient pid files and logs live under `/tmp/standalonebase`, which is RAM-backed. Per-frame and per-request traces are opt-in (`SB_DEBUG=1`, `SB_HTTP_TRACE=1`), and the supervisor rotates service logs above 256 KiB.

Standalone Radio, sbupnp and the network-music overlay depend on sbbase's HTTP API.

# Storage component

`StorageManager.lua` is the applet-facing API. It consumes the read-only, line-oriented output of the static `sb-storage-helper`. The helper owns kernel-interface parsing and compatibility policy; Lua owns presentation. Expansion is intentionally absent from both layers.

The separately validated `sbubifs` architecture is integrated through
`storage-setup.sh` and the fail-open early-boot `storage-boot.sh`; see
`EXTENDED_STORAGE.md`. Lua does not perform UBI or mount operations directly.
