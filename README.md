# ntp-server — chrony + Alloy on an Orange Pi

A public `pool.ntp.org` NTP server. `chrony` syncs over NTP unicast from a local time
grandmaster (with fallback sources so a bad grandmaster gets outvoted), serves clients on
UDP 123, and optionally serves NTS on TCP 4460. A Grafana Alloy sidecar scrapes chrony +
host metrics to VictoriaMetrics and tails container logs to VictoriaLogs.

> **Note (2026-10):** on ouranos, Alloy is now deployed from the azureolympos repo
> (`hosts/ouranos/stacks/alloy/`) with the fleet label scheme, not from this repo's
> `alloy` service and `config/config.alloy`. Metrics still carry `host` (the node job is
> `integrations/unix`). Logs are `{job="containers", compose_project="ntp-server",
> container_name=…}`, and `host` is a field, not a stream label. The dashboards here
> follow that scheme. The bundled Alloy config stays as a standalone reference, but its
> log labels (`job="ntp-server"`, `container`) no longer match the dashboards.

```
                    ┌─────────────────────────────────────┐
NTP clients ──UDP 123──▶ chrony (network_mode: host) ──────┤ /var/lib/chrony (drift, NTS dump)
NTS clients ──TCP 4460──▶  │                               │
                 /run/chrony/chronyd.sock (unix, shared vol) │
                            │                                │
                    chrony-exporter ──127.0.0.1:9123──▶ Alloy ──remote_write──▶ VictoriaMetrics
                                                          │  └─loki push───────▶ VictoriaLogs
                    ntp-clients-exporter ─127.0.0.1:9124──┘
                      └─AF_PACKET (NET_RAW) sniffs UDP 123 off the wire
                                                docker.sock (container logs)
```

All four containers run `network_mode: host`. `chrony`'s control socket
(`bindcmdaddress /run/chrony/chronyd.sock`, `cmdport 0`) is a unix socket on a
named volume shared only with `chrony-exporter` (needed for `serverstats`,
which chronyd refuses over the UDP control protocol); `chrony-exporter`/Alloy's
listeners are loopback-only — only UDP 123 (and TCP 4460 for NTS) are reachable
from outside the host. `ntp-clients-exporter` never talks to chronyd; it reads UDP 123
straight off the wire with an `AF_PACKET` socket and a kernel-side BPF filter, which is
why it holds `NET_RAW`.

## Host prep (Orange Pi)

Two time daemons fighting over the clock is the main failure mode — the host's own daemon
must be off and masked before the container starts.

Why: Linux does not namespace the system clock, so a container shares `CLOCK_REALTIME` with
the host. The `chrony` container is granted `CAP_SYS_TIME` in `compose.yaml`, which lets
chronyd call `adjtimex`/`settimeofday` on that shared clock — it *is* the host's time
daemon, just packaged as a container. A second daemon (timesyncd, host chrony/ntpd) would
steer the same clock toward its own sources and each would keep correcting the other's
adjustments (drift oscillation, sources flagged as falsetickers, corrupted drift file). A
host chronyd/ntpd would also contend for UDP 123 since the container uses `network_mode: host`.
Mask rather than only disable: timesyncd gets re-enabled by systemd presets, package
upgrades, and network-manager hooks.

Dropping `SYS_TIME` is not a substitute. chronyd would then be unable to adjust the clock
(`adjtimex failed: Operation not permitted`), would keep reporting an uncorrected offset,
and would serve whatever time timesyncd's SNTP loop leaves on the clock — far less accurate
than chrony disciplining against the grandmaster directly.

```sh
sudo systemctl disable --now systemd-timesyncd.service
sudo systemctl mask systemd-timesyncd.service
sudo systemctl disable --now chronyd.service ntpd.service ntp.service 2>/dev/null
sudo systemctl mask chronyd.service ntpd.service ntp.service 2>/dev/null
```

Then run the checker, which verifies all of the above plus UDP 123 is free, the Docker
logging driver, and prints values you'll need for `.env` — it can also apply the fixes
above for you (`--fix` to apply without prompting, or run it interactively and answer
`y` per problem; `--no-fix` to only check):

```sh
scripts/check-host.sh
```

It reports:
- `DOCKER_GID` — the `docker` group's gid, needed so Alloy's `group_add` can read
  `/var/run/docker.sock` as an unprivileged user.
- Docker's `LoggingDriver` must be `json-file` or `local` — Alloy's `discovery.docker` /
  `loki.source.docker` tail container stdout via the Docker API, which needs one of these.
- `/sys/class/hwmon/*/name` entries — the dashboard's Temperature panel is pinned to the
  Orange Pi 5's hwmon names (`*_thermal` + `nvme`, matched on the `chip_name` label); on a
  different board, use these names to edit the panel's `chip_name` regex.

It also checks `net.core.rmem_max`/`rmem_default` (kernel ceilings on socket buffers) and
`net.core.netdev_max_backlog` (per-CPU packet backlog), raised to 64 MiB / 16 MiB / 5000
respectively to keep up with the exporter's `NTP_CAPTURE_RING_BYTES` (default 64 MiB) at
5K req/s — the kernel silently caps requests above these, and once a buffer fills it drops
packets before they ever reach the exporter (`ntp_capture_kernel_drops_total`, see below).
The checker offers to raise all three via one `sysctl.d` drop-in; it's a `WARN`, not a
`FAIL`, because a capped buffer degrades under load rather than breaking the container
outright.

It also checks RT group scheduling (kernel config and `/proc/cmdline`), which makes the
kernel refuse chronyd's real-time priority: a warning if `CHRONY_SCHED_PRIORITY` in `.env`
is above `0`, otherwise informational (see "Real-time scheduling" below). It also asserts at least
2 GB of RAM when `CLIENTLOGLIMIT` (read from `.env`) is raised above 64 MiB.

It pins the NIC's IRQ(s) to cpu 5 (alongside `chrony`'s `cpuset: "4,5"`) so interrupt
handling and chronyd share cores instead of contending with the exporter on `6,7`. The NIC
is the default route's interface (override with `NTP_NIC`). The fix installs
`scripts/nic-irq-affinity.sh` and `nic-irq-affinity.service`, which re-applies the pin at
every boot.

It also creates `./chrony-data` next to the compose file if missing. Alloy keeps its state
(remote_write WAL, log positions) on a 256m tmpfs so it never writes to the Pi's storage;
the cost is that samples buffered during a VictoriaMetrics outage don't survive a restart.

## Firewall / port-forward

- Forward **UDP 123** to the Pi's static/reserved LAN IP. This is the only port pool
  clients need.
- If NTS is enabled, also forward **TCP 4460**.
- If your router does hairpin NAT, note that a LAN client querying the public IP/hostname
  may not reach the Pi unless hairpin NAT (NAT loopback) is supported — test from outside
  the LAN (or from a client that bypasses the router's NAT, e.g. a phone on cellular) to
  confirm the forward actually works end to end.

## Configure

Copy `.env.example` to `.env` and fill in:

| Var | Required | Notes |
|---|---|---|
| `NTP_SERVER_TAG` | no | Tag of `ghcr.io/metril/ntp-server` to run (default `latest`); pin to `X.Y.Z` in production. |
| `GRANDMASTER_HOST` | yes | Local time grandmaster, synced via NTP unicast (`prefer`). |
| `ALLOY_INSTANCE` | yes | `host` label on metrics/logs; set to this host's name. |
| `VM_URL` | yes | VictoriaMetrics remote_write endpoint. |
| `VM_USER` / `VM_PASSWORD` | yes | Basic auth for `VM_URL`. |
| `VL_URL` | yes | VictoriaLogs Loki-push endpoint. |
| `VL_USER` / `VL_PASSWORD` | yes | Basic auth for `VL_URL`. |
| `DOCKER_GID` | yes | From `scripts/check-host.sh`; lets Alloy read `docker.sock`. |
| `POOL_SERVERS` | no | Extra space-separated fallback NTP servers (added on top of the built-in `time.cloudflare.com`, `time.nist.gov`, `pool 2.pool.ntp.org`). |
| `RATELIMIT_INTERVAL` / `RATELIMIT_BURST` / `RATELIMIT_LEAK` | no | `ratelimit` line defaults (`-4` / `16` / `1`), sized for ~5K req/s pool traffic; see "Rate limit & clientloglimit tuning" below to tighten back down. |
| `CLIENTLOGLIMIT` | no | Bytes of per-client log memory (default `268435456` = 256 MiB, ~2.6M client records); never set `noclientlog`, it disables `ratelimit`. |
| `CHRONY_SCHED_PRIORITY` | no | SCHED_FIFO priority for chronyd (default `0` = no real-time scheduling). The kernel may refuse it silently; see "Real-time scheduling". |
| `NTP_CAPTURE_WORKERS` | no | Capture worker threads reading the TPACKET_V3 ring, fanned out via `PACKET_FANOUT` (default `4`). |
| `NTP_CAPTURE_RING_BYTES` | no | Total size in bytes of the capture ring buffer (default `67108864` = 64 MiB). Raise if `ntp_capture_kernel_drops_total` climbs under load. |
| `NTS_ENABLED` | no | `true` to enable NTS (see below); default `false`. |
| `NTS_CERT_DIR` | if NTS | Host directory containing an externally-renewed cert/key, mounted read-only at `/certs` (mount the directory, not the files, so renewal isn't orphaned by inode pinning — see `.env.example` for the Let's Encrypt symlink caveat). |
| `NTS_CERT_NAME` / `NTS_KEY_NAME` | no | Cert/key paths relative to `NTS_CERT_DIR` (default `fullchain.pem` / `privkey.pem`). |
| `NTPPOOL_IPV4` | no | This server's public IPv4; polls its pool.ntp.org monitoring score. Leave empty to skip. |
| `GEOIPUPDATE_ACCOUNT_ID` / `GEOIPUPDATE_LICENSE_KEY` | no | MaxMind GeoLite2 credentials for client geo/ASN metrics. Leave empty to skip. |
| `NTP_ASN_TOP_N` | no | Top ASNs kept as distinct labels before folding the rest into `asn="other"` (default `25`). |
| `CLIENTS_POLL_INTERVAL` | no | Seconds between metric flushes of the passive capture aggregator (default `15`). |

## Deploy

```sh
docker compose --profile geoip pull
docker compose --profile geoip up -d
```

`--profile geoip` starts the `geoipupdate` service that fetches the GeoLite2
databases for the client geography panels. It is required on every `up`, `pull`,
`down`, and `restart`: a plain `docker compose up -d` skips it and the dashboard
shows every client as country "unknown". Only omit it if you have no MaxMind
credentials (see "Client geography + pool.ntp.org score").

With NTS enabled, layer the overlay that mounts the cert/key (also requires
`NTS_ENABLED=true` in `.env`):

```sh
docker compose --profile geoip -f compose.yaml -f compose.nts.yaml up -d
```

## Releases

Pushes to `main` build and publish `edge` and `sha-<short>` image tags. Pushing a
`vX.Y.Z` tag builds for `amd64`+`arm64`, publishes `X.Y.Z`, `X.Y`, and `latest`, and
creates a GitHub Release.

## Verify

On the Pi:

```sh
scripts/test-ntp.sh
```

This runs `docker compose exec chrony chronyc tracking|sources -v|sourcestats|serverstats`, checks
`chrony_tracking_stratum` on `curl 127.0.0.1:9123/metrics`, and hits Alloy's
`/-/ready`. Expect the grandmaster to show as the selected source (`^*`) at
stratum grandmaster+1.

From another host (the control port is loopback-only, so `chronyc -h <pi>` will fail —
that's expected):

```sh
ntpdate -q <pi-ip-or-hostname>
# or
sntp <pi-ip-or-hostname>
```

In VictoriaMetrics/VictoriaLogs:

To load-test the rate-limit/scheduling tuning before relying on real pool traffic, use
`scripts/ntp-load` to generate synthetic NTP request volume against the Pi and watch
`ntp_capture_kernel_drops_total` / `chrony_serverstats_client_log_records_dropped_total`
stay flat at the target rate.

```
chrony_tracking_stratum{host="<ALLOY_INSTANCE>"}
{job="containers", compose_project="ntp-server"}
```

## Grafana import

Import `dashboards/ntp-server.json` and `dashboards/ntp-server-logs.json`. Each has its
own datasource variable — bind `datasource` (Prometheus, ntp-server.json) and
`logs_datasource` (Loki-compatible, ntp-server-logs.json) to your VictoriaMetrics /
VictoriaLogs datasources on import, and set the `host` variable to `ALLOY_INSTANCE`.

The "Requests by country" geomap uses CARTO basemap tiles, which need a free API key
(https://carto.com/basemaps/apikey/). Replace `CARTO_API_KEY` in the panel's basemap
URL after import. Grafana 13.3+ switches to CARTO vector styles that need no key, so
the basemap can be reset to "Default" once you upgrade.

## pool.ntp.org registration

1. The Pi needs a static LAN IP and a stable public IP (or DNS record) with UDP 123
   forwarded, as above.
2. Register at [manage.ntp.org](https://manage.ntp.org).
3. Start with a **low "net speed"** setting — pool.ntp.org ramps up traffic to new servers
   gradually as their score proves stable, so expect query volume to grow over days/weeks,
   not instantly.
4. The server needs a monitoring score of **+10** before the pool routes real client
   traffic to it; watch the score climb in manage.ntp.org and don't raise net speed until
   it's stable there.

## Rate limit & clientloglimit tuning

`ratelimit interval ${RATELIMIT_INTERVAL} burst ${RATELIMIT_BURST} leak ${RATELIMIT_LEAK}` in
`chrony.conf.template` throttles abusive clients; `clientloglimit` bounds the memory used
to track per-client state for it. The shipped defaults (`-4` / `16` / `1` / `268435456`)
are sized for ~5K req/s of pool traffic:

- `interval` is log2 seconds between requests a client is allowed before limiting starts —
  `-4` means 2^4 = 16 responses/s per client before it kicks in (chrony's own default is
  `3`, one every 8s, far too strict for pool volume).
- `burst` (`16`) is how many requests above that rate a client can burst before being
  limited.
- `leak N` still answers 1 in 2^N rate-limited requests — `1` means 1 in 2 (chrony's
  default `2` is 1 in 4).
- `clientloglimit` (`268435456` = 256 MiB) is the memory budget for per-client state; at
  ~100 bytes/record that's roughly 2.6M tracked clients. `scripts/check-host.sh` requires
  >=2 GB host RAM whenever this is raised above 64 MiB.

Watch:

```
chrony_serverstats_client_log_records_dropped_total
```

If this counter is climbing, the client log is full and `ratelimit` can no longer track
new clients accurately — raise `CLIENTLOGLIMIT` in `.env` and redeploy. Don't disable
tracking (`noclientlog`) to fix it — that kills `ratelimit`. It does **not** affect the
client geography metrics: those come from passive packet capture, not chronyd's client
table.

To tighten back toward stock chrony behavior (e.g. after pool.ntp.org traffic settles, or
if a single client is hammering the server), set in `.env`:

```
RATELIMIT_INTERVAL=3
RATELIMIT_BURST=8
RATELIMIT_LEAK=2
```

### Real-time scheduling

`CHRONY_SCHED_PRIORITY` above `0` asks for `SCHED_FIFO` at that priority (`SYS_NICE` is
granted in `compose.yaml`). It is off by default: this server does not need it. If the
kernel refuses, chronyd runs unprioritized and logs nothing, so check with
`chrt -p $(pidof chronyd)`.

On kernels built with `CONFIG_RT_GROUP_SCHED=y`, containers on cgroup v2 have no real-time
budget, so the request is most likely refused and no compose setting helps. Kernels 6.16
and newer can turn RT group scheduling off with the `rt_group_sched=0` boot parameter.
`scripts/check-host.sh` reports which case applies.

### Memory locking

`lock_all` in `chrony.conf.template` keeps chronyd from being paged out, whatever the
scheduling priority. `compose.yaml` sets `ulimits: memlock: -1` for it; without that
Docker's 8 MiB limit applies and chronyd logs `setrlimit() failed`. Locked memory stays
resident: about 10 MiB at startup, growing with the client log, so budget at least
`CLIENTLOGLIMIT` (256 MiB by default) of RAM for it.

`compose.yaml` also pins `chrony` to cpus `4,5` and `ntp-clients-exporter` to `6,7`, off
the Orange Pi 5's A55 cluster (0-3), so both stay on A76 cores without contending with
each other.

## Leap seconds

The image runs chrony 4.8 (Alpine 3.23) with `leapseclist`, reading
`/usr/share/zoneinfo/leap-seconds.list` from the image's `tzdata` package. The list has an
expiry date and is only updated by a new image, so pull a fresh release (or rebuild with
`docker build --pull --no-cache`) from time to time, at least every few months.

## Client geography + pool.ntp.org score

The `ntp-clients-exporter` sidecar (Go) captures NTP packets passively. It opens an unbound
`AF_PACKET`/`SOCK_RAW` socket in `TPACKET_V3` ring-buffer mode with a kernel-side classic-BPF
filter equivalent to `udp port 123` (IPv4 and IPv6), so the kernel discards everything else
before it reaches userspace; `PACKET_FANOUT` spreads ring reads across
`NTP_CAPTURE_WORKERS` threads for 5K req/s throughput. chronyd is never queried — at pool
traffic rates a `chronyc clients` dump can't finish, and asking for one competes with
serving NTP on chronyd's own thread. This is why the container runs with `cap_drop: [ALL]`
and `cap_add: [NET_RAW]`.

Every `CLIENTS_POLL_INTERVAL` seconds (default 15) the collector flushes its in-memory
aggregates: `ntp_client_requests_total` and `ntp_client_requests_by_asn_total` count
client requests (packets to port 123 on a local address); `ntp_client_drops_total` is
`max(0, requests - responses)` per country per flush, i.e. requests not answered within
the flush window. Replies to clients that use source port 123 (both ports 123) are told
apart from requests by a local source IP. What remains is mostly chrony's `ratelimit`
drops, plus flush-boundary skew and capture loss (see `ntp_capture_kernel_drops_total`).
`chrony_serverstats_ntp_packets_dropped_total` is the authoritative drop count.
`ntp_clients_active` is the number of distinct IPs seen in the last 300s;
`ntp_clients_unique_daily` is a HyperLogLog estimate (~1 % error) over 24 hourly sketches;
`ntp_clients_scrape_success` is 1 while the capture socket is open.
`ntp_capture_packets_total{direction}`, `ntp_capture_parse_errors_total`,
`ntp_capture_loop_errors_total`, and `ntp_capture_kernel_drops_total` are self-monitoring.
`ntp_capture_rcvbuf_bytes` now reports the total size in bytes of the TPACKET_V3 ring
buffer (`NTP_CAPTURE_RING_BYTES`) rather than a socket's `SO_RCVBUF` — watch it alongside
`ntp_capture_kernel_drops_total`; if drops climb, raise `NTP_CAPTURE_RING_BYTES` (and
confirm `net.core.rmem_max`/`rmem_default` aren't capping it — see "Host prep" above).
`ntp_geoip_database_loaded{db="country"|"asn"}` is 1 while the corresponding GeoLite2 mmdb
is open and readable, 0 if it's missing or failed to open.
`ntp_client_requests_by_version_total{version}` and `ntp_client_requests_by_family_total{family}`
break requests down by NTP version and IP family. `ntp_response_latency_seconds` is the
server's request-to-response latency measured passively at the capture point (kernel
receive timestamps on the request and its reply), not the client's round-trip time;
pairing is best-effort by echoed transmit timestamp, so an unanswered request is simply
never observed. `ntp_client_request_interval_seconds` is the time between consecutive
requests from the same client IP, capped by the 300s active-client window.
`ntp_capture_pending_overflow_total` counts requests dropped from the request/response
pairing table because it was full.
Separately the sidecar polls `ntppool.org`'s public score JSON (`ntppool_score`,
`ntppool_monitor_score`, `ntppool_monitor_offset_seconds`, `ntppool_monitor_rtt_seconds`).
Both feed the dashboard's Clients and pool.ntp.org rows. NTS-KE (TCP 4460) is not captured.
Capture uses an unbound `AF_PACKET` socket and assumes NTP arrives on a single physical
interface; a bridge whose member is that interface would count each packet twice.

**Privacy**: raw client IPs never leave the Pi and are never written to disk. Each IP is
geo/ASN-enriched in process memory against local MaxMind databases and then held only as
a last-seen timestamp in the 300s active window and as hashed bits in the HyperLogLog
sketches. Only country/ASN labels and counts are exported — no IP-labeled metric, and no
IP in any log line.

Setup:

1. Sign up for a free MaxMind account at [maxmind.com](https://www.maxmind.com/en/geolite2/signup),
   generate a license key under *My License Keys*, and set `GEOIPUPDATE_ACCOUNT_ID` /
   `GEOIPUPDATE_LICENSE_KEY` in `.env`. The `geoipupdate` service is gated behind the
   `geoip` compose profile, so start it with `--profile geoip` or
   `COMPOSE_PROFILES=geoip` once those are set; it then fetches
   `GeoLite2-Country`/`GeoLite2-ASN` into the `geoip` volume on start and weekly thereafter.
   Without it (or before the DBs land), client geo/ASN metrics report country="unknown".
2. Set `NTPPOOL_IPV4` to this server's public IPv4 to enable the pool.ntp.org score
   collector; leave it empty to skip it.
3. `NTP_ASN_TOP_N` (default `25`) bounds `ntp_client_requests_by_asn_total` cardinality —
   only the top-N ASNs by cumulative traffic get their own label value, the rest fold into
   `asn="other"`. Country cardinality is naturally bounded (≤ ~250 ISO codes), so it has no
   equivalent knob.
4. Import `alerts/ntppool-score.yaml` into Grafana (provisioned alert rule, fires when
   `ntppool_score < 10` for 15m) alongside the dashboard.
5. Import `alerts/ntp-server.yaml` into Grafana for chrony, GeoIP, and passive-capture health alerts.

## NTS notes

- Cert/key renewal is **external** — nothing in this stack issues or renews certificates.
  Point `NTS_CERT_DIR` at the directory your renewal process (e.g. certbot) writes into
  (not the individual files — see `.env.example`).
- chrony 4.8 cannot hot-reload `ntsservercert`/`ntsserverkey`. The entrypoint watches the
  mounted cert/key directories with `inotifywait` (watching directories, not the files
  themselves, since certbot's renewal replaces files in `archive/` and repoints the
  `live/` symlinks rather than editing them in place) and re-hashes the cert+key on any
  event; on a change it exits, and `restart: unless-stopped` brings the container back up
  with the new files. NTS-KE cookies survive the restart via `ntsdumpdir`. This requires
  `NTS_CERT_DIR` to be a local-filesystem bind mount — inotify events don't propagate over
  network filesystems (NFS, etc.).
- The cert's CN/SAN **must match the DNS name clients use** to connect over NTS (the name
  they put in `server ... nts`), not the Pi's internal hostname.
- The key is copied into the container at `/tmp/nts-server.key`, owned `root:chrony`, mode
  `0640`, on every start and every detected change — this is what lets the dropped-privilege
  `chrony` user read a key whose host-mounted original isn't group-readable by it.

## Troubleshooting

- **`chrony_up` is `0`**: `chrony-exporter` talks to chrony over
  `unix:///run/chrony/chronyd.sock`, a socket on the shared `chrony-run` volume. Check
  `bindcmdaddress`/`cmdport` in the rendered `/tmp/chrony.conf` inside the `chrony`
  container (should be the socket path / `0`), that both containers mount `chrony-run`,
  that `chrony-exporter`'s `user:` in compose.yaml matches the `chrony` uid:gid baked into
  the image, and that the `chrony` container's healthcheck (`chronyc tracking`) is passing.
  If `scrape_duration_seconds{job="chrony"}` sits at exactly 5 s, a collector is hitting
  `--chrony.timeout`; never re-enable `--collector.clients` on this exporter, the client
  table is far too large to page over cmdmon.
- **`ntp_clients_scrape_success` is `0`**: `ntp-clients-exporter` couldn't open its
  `AF_PACKET` socket. Check that the service has `cap_add: [NET_RAW]` and is not pinned to
  a `user:` in compose.yaml; the exporter retries the open every 30s and logs the errno.
- **No logs in VictoriaLogs**: confirm Docker's logging driver is `json-file` or `local`
  (`scripts/check-host.sh` checks this) — Alloy's `loki.source.docker` can't tail
  `journald` or other drivers.
- **Offset/stratum look wrong or clock is stepping unexpectedly**: check for a second time
  daemon still running on the host (`systemd-timesyncd`, `chronyd`, `ntpd`) — two steppers
  fighting is the most common cause; re-run `scripts/check-host.sh`.
- **Temperature panel is empty**: the panel is pinned to the Orange Pi 5's hwmon names
  (`node_hwmon_temp_celsius{chip_name=~".*_thermal|nvme"}`); on a different board, run
  `scripts/check-host.sh` (or `cat /sys/class/hwmon/*/name`) and edit the panel's
  `chip_name` regex to match the printed names.
