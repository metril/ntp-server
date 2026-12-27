#!/bin/sh
# check-host.sh: verify the host is ready to run the chrony container.
#
# Exits non-zero if any BLOCKING problem is found (a competing time daemon
# still active, or something already bound to UDP 123). Informational items
# (docker gid, hwmon names, logging driver) are printed either way so the
# operator can wire them into .env / compose without a second pass.
#
# Usage: check-host.sh [--fix|--no-fix] [-h|--help]
#   --fix     apply fixes for detected problems without prompting
#   --no-fix  check only, never prompt or fix (default when stdin isn't a tty)
#   (none)    if stdin is a tty, prompt per problem "Fix now? [y/N]";
#             otherwise behaves like --no-fix
set -u

status=0
MODE=""

usage() {
    cat <<'EOF'
Usage: check-host.sh [--fix|--no-fix] [-h|--help]

  --fix     apply fixes for detected problems without prompting
  --no-fix  check only, never prompt or fix (this is the default when
            stdin is not a terminal)
  -h, --help  show this help

With no flag and an interactive terminal, you're prompted per problem:
"Fix now? [y/N]".
EOF
}

for arg in "$@"; do
    case "$arg" in
        --fix) MODE="fix" ;;
        --no-fix) MODE="nofix" ;;
        -h|--help) usage; exit 0 ;;
        *)
            echo "unknown argument: $arg" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -z "$MODE" ]; then
    if [ -t 0 ]; then
        MODE="prompt"
    else
        MODE="nofix"
    fi
fi

fail() {
    echo "FAIL: $*" >&2
    status=1
}

warn() {
    echo "WARN: $*" >&2
}

info() {
    echo "INFO: $*"
}

# ---------------------------------------------------------------------------
# offer_fix "description" "command" "fail|warn"
#
# Prints the command, then either applies it (--fix), prompts for it
# (interactive default), or just reports it (--no-fix / non-interactive).
# If root is needed and we're not root, prefixes with sudo when available;
# with neither root nor sudo, prints the manual command and gives up.
# Returns 0 if the problem is now fixed, 1 otherwise (and logs via
# fail()/warn() per the given severity so callers don't have to).
# ---------------------------------------------------------------------------
offer_fix() {
    desc="$1"
    cmd="$2"
    severity="$3"

    if [ "$MODE" = "nofix" ]; then
        if [ "$severity" = "fail" ]; then fail "$desc - fix: $cmd"; else warn "$desc - fix: $cmd"; fi
        return 1
    fi

    if [ "$(id -u)" = "0" ]; then
        run_cmd="$cmd"
    elif command -v sudo >/dev/null 2>&1; then
        run_cmd="sudo $cmd"
    else
        echo "MANUAL: $desc - run: $cmd" >&2
        if [ "$severity" = "fail" ]; then fail "$desc - fix: $cmd"; else warn "$desc - fix: $cmd"; fi
        return 1
    fi

    if [ "$MODE" = "fix" ]; then
        apply=1
    else
        printf '%s\n  %s\n' "$desc" "$run_cmd"
        printf 'Fix now? [y/N] '
        if [ -r /dev/tty ]; then
            read -r ans < /dev/tty
        else
            read -r ans
        fi
        case "$ans" in
            [yY]*) apply=1 ;;
            *) apply=0 ;;
        esac
    fi

    if [ "$apply" = "1" ]; then
        echo "Running: $run_cmd"
        if sh -c "$run_cmd"; then
            echo "OK: $desc"
            return 0
        fi
        echo "FAILED: $desc"
    else
        echo "SKIPPED: $desc"
    fi
    if [ "$severity" = "fail" ]; then fail "$desc - fix: $cmd"; else warn "$desc - fix: $cmd"; fi
    return 1
}

# ---------------------------------------------------------------------------
# Competing time daemons. Two steppers (a host daemon and the container)
# fighting over the clock is one of the documented risks; both must be
# inactive AND masked so a reboot doesn't silently bring one back.
# ---------------------------------------------------------------------------
DAEMON_UNITS="systemd-timesyncd.service chronyd.service ntpd.service ntp.service ntpsec.service"

check_daemon() {
    unit="$1"
    if ! command -v systemctl >/dev/null 2>&1; then
        warn "systemctl not found, cannot check $unit"
        return
    fi

    if systemctl is-active --quiet "$unit" 2>/dev/null; then
        offer_fix "$unit is active" "systemctl disable --now $unit" fail
    fi

    if ! systemctl is-enabled --quiet "$unit" 2>/dev/null; then
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        case "$state" in
            masked)
                info "$unit is masked"
                ;;
            ""|not-found|disabled)
                offer_fix "$unit is not masked (state: ${state:-unknown})" "systemctl mask $unit" warn
                ;;
            *)
                offer_fix "$unit is in unexpected state '$state' (not masked/disabled/not-found)" "systemctl mask $unit" warn
                ;;
        esac
    fi
}

for unit in $DAEMON_UNITS; do
    check_daemon "$unit"
done

# Re-run once so a fix applied above (e.g. disabling an active daemon) is
# reflected in the final exit status, not just in the fixed-at-the-time check.
if command -v systemctl >/dev/null 2>&1; then
    for unit in $DAEMON_UNITS; do
        if systemctl is-active --quiet "$unit" 2>/dev/null; then
            status=1
        fi
    done
fi

# ---------------------------------------------------------------------------
# UDP 123 must be free for the container (network_mode: host).
# ---------------------------------------------------------------------------
if command -v ss >/dev/null 2>&1; then
    listeners=$(ss -lunp 2>/dev/null | awk 'NR>1 && $4 ~ /:123$/')
    if [ -n "$listeners" ]; then
        if echo "$listeners" | grep -Eq 'chronyd|ntpd|ntpsec|systemd-timesyncd'; then
            fail "UDP 123 is still bound by a time daemon (see daemon checks above):"
        else
            fail "something is already listening on UDP 123 (no automatic fix):"
        fi
        echo "$listeners" >&2
    else
        info "UDP 123 is free"
    fi
else
    warn "ss not found, cannot check UDP 123"
fi

# ---------------------------------------------------------------------------
# net.core.rmem_max/rmem_default/netdev_max_backlog must be large enough
# that the exporter's TPACKET_V3 ring (64 MiB default, NTP_CAPTURE_RING_BYTES)
# and the NIC's per-CPU backlog aren't silently capped -- a capped buffer
# overflows under 5K req/s load and packets are dropped before userspace
# ever sees them.
# ---------------------------------------------------------------------------
if command -v sysctl >/dev/null 2>&1; then
    rmem_max=$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)
    rmem_default=$(sysctl -n net.core.rmem_default 2>/dev/null || echo 0)
    netdev_backlog=$(sysctl -n net.core.netdev_max_backlog 2>/dev/null || echo 0)
    sysctl_bad=0
    [ "$rmem_max" -lt 67108864 ] && sysctl_bad=1
    [ "$rmem_default" -lt 16777216 ] && sysctl_bad=1
    [ "$netdev_backlog" -lt 5000 ] && sysctl_bad=1
    if [ "$sysctl_bad" -eq 1 ]; then
        offer_fix \
            "net.core.rmem_max=${rmem_max} rmem_default=${rmem_default} netdev_max_backlog=${netdev_backlog}, below the 67108864/16777216/5000 the capture path needs" \
            "sh -c 'printf \"net.core.rmem_max = 67108864\nnet.core.rmem_default = 16777216\nnet.core.netdev_max_backlog = 5000\n\" > /etc/sysctl.d/90-ntp-capture.conf && chmod 0644 /etc/sysctl.d/90-ntp-capture.conf && sysctl --system'" \
            warn
    else
        info "net.core.rmem_max=${rmem_max} rmem_default=${rmem_default} netdev_max_backlog=${netdev_backlog}"
    fi
else
    warn "sysctl not found, cannot check net.core.rmem_max/rmem_default/netdev_max_backlog"
fi

# ---------------------------------------------------------------------------
# RT group scheduling (CONFIG_RT_GROUP_SCHED) gives cgroups no real-time
# runtime by default (and cgroup v2 cannot grant any), so chronyd's SCHED_FIFO
# request (CHRONY_SCHED_PRIORITY > 0) is refused despite CAP_SYS_NICE, and
# chronyd logs nothing about it.
# ---------------------------------------------------------------------------
env_file="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)/.env"
sched_priority=0
if [ -f "$env_file" ]; then
    file_value=$(grep -E '^CHRONY_SCHED_PRIORITY=' "$env_file" 2>/dev/null | tail -n1 | cut -d= -f2- | sed 's/[[:space:]]#.*//' | tr -d "\"' \r")
    [ -n "$file_value" ] && sched_priority="$file_value"
fi

# on | off | unknown
rt_group=""
for rt_runtime_file in \
    /sys/fs/cgroup/cpu.rt_runtime_us \
    /sys/fs/cgroup/cpu/cpu.rt_runtime_us \
    /sys/fs/cgroup/cpu,cpuacct/cpu.rt_runtime_us
do
    [ -e "$rt_runtime_file" ] && rt_group=on
done
if [ -z "$rt_group" ]; then
    kconfig=""
    if [ -r /proc/config.gz ]; then
        kconfig=$(gzip -dc /proc/config.gz 2>/dev/null)
    fi
    boot_config="/boot/config-$(uname -r)"
    if [ -z "$kconfig" ] && [ -r "$boot_config" ]; then
        kconfig=$(cat "$boot_config" 2>/dev/null)
    fi
    if [ -z "$kconfig" ]; then
        rt_group=unknown
    elif ! echo "$kconfig" | grep -q '^CONFIG_RT_GROUP_SCHED=y'; then
        rt_group=off
    else
        rt_group=on
        # Kernels that know rt_group_sched= (6.16+) list this option.
        if echo "$kconfig" | grep -q 'CONFIG_RT_GROUP_SCHED_DEFAULT_DISABLED'; then
            echo "$kconfig" | grep -q '^CONFIG_RT_GROUP_SCHED_DEFAULT_DISABLED=y' && rt_group=off
            cmdline=$(cat /proc/cmdline 2>/dev/null)
            for arg in $cmdline; do
                case "$arg" in
                    rt_group_sched=[1yY]*|rt_group_sched=[oO][nN]) rt_group=on ;;
                    rt_group_sched=[0nN]*|rt_group_sched=[oO][fF]*) rt_group=off ;;
                esac
            done
        fi
    fi
fi

case "$rt_group" in
    on) rt_msg="RT group scheduling is active - chronyd's SCHED_FIFO request will likely be refused (6.16+ kernels: boot with rt_group_sched=0); verify with: chrt -p \$(pidof chronyd)" ;;
    unknown) rt_msg="RT group scheduling: unknown (cannot read the kernel config); verify SCHED_FIFO with: chrt -p \$(pidof chronyd)" ;;
    *) rt_msg="RT group scheduling is not active (does not restrict SCHED_FIFO)" ;;
esac
if [ "$rt_group" != "off" ] && [ "$sched_priority" -gt 0 ] 2>/dev/null; then
    warn "CHRONY_SCHED_PRIORITY=${sched_priority}: $rt_msg"
else
    info "$rt_msg (CHRONY_SCHED_PRIORITY=${sched_priority})"
fi

# ---------------------------------------------------------------------------
# Pin the NIC's IRQ(s) to cpu 5, alongside chrony's cpuset (compose.yaml
# pins chrony to cpus 4,5) so interrupt handling and chronyd share an A76
# core close to each other instead of contending with the capture exporter
# (pinned to 6,7). A systemd unit re-applies the pin at boot. The NIC is the
# default route's interface unless NTP_NIC overrides it.
# ---------------------------------------------------------------------------
nic="${NTP_NIC:-}"
if [ -z "$nic" ] && command -v ip >/dev/null 2>&1; then
    nic=$(ip -o route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
fi
nic_irqs=""
if [ -n "$nic" ]; then
    # A whole field equal to the interface, or starting "<nic>-" / "<nic>:".
    nic_irqs=$(awk -v nic="$nic" '$1 ~ /^[0-9]+:$/ {
        for (i = 2; i <= NF; i++) {
            f = $i
            sub(/,$/, "", f)
            if (f == nic || index(f, nic "-") == 1 || index(f, nic ":") == 1) {
                sub(/:$/, "", $1)
                print $1
                break
            }
        }
    }' /proc/interrupts 2>/dev/null)
fi
if [ -z "$nic" ]; then
    warn "no default-route interface found (set NTP_NIC), skipping IRQ affinity pin"
elif [ -z "$nic_irqs" ]; then
    warn "no $nic IRQ found in /proc/interrupts, skipping IRQ affinity pin"
else
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    unit_dir=/etc/systemd/system
    dropin="$unit_dir/nic-irq-affinity.service.d/nic.conf"
    pin_problem=""
    for irq in $nic_irqs; do
        current=$(cat "/proc/irq/${irq}/smp_affinity_list" 2>/dev/null || echo "?")
        [ "$current" = "5" ] || pin_problem="$pin_problem IRQ $irq affinity is '$current';"
    done
    if ! systemctl is-enabled --quiet nic-irq-affinity.service 2>/dev/null; then
        pin_problem="$pin_problem nic-irq-affinity.service is not enabled;"
    fi
    if ! cmp -s "$script_dir/nic-irq-affinity.sh" /usr/local/sbin/nic-irq-affinity.sh ||
        ! cmp -s "$script_dir/nic-irq-affinity.service" "$unit_dir/nic-irq-affinity.service"; then
        pin_problem="$pin_problem installed pin script/unit missing or outdated;"
    fi
    dropin_nic=$(sed -n 's/^Environment=NTP_NIC=//p' "$dropin" 2>/dev/null)
    if [ "$dropin_nic" != "${NTP_NIC:-}" ]; then
        pin_problem="$pin_problem boot-time NTP_NIC override is '$dropin_nic', want '${NTP_NIC:-}';"
    fi
    if [ -z "$pin_problem" ]; then
        info "$nic IRQ(s) pinned to cpu 5 and nic-irq-affinity.service is enabled"
    else
        pin_cmd="install -m 0755 \"$script_dir/nic-irq-affinity.sh\" /usr/local/sbin/nic-irq-affinity.sh && install -m 0644 \"$script_dir/nic-irq-affinity.service\" $unit_dir/nic-irq-affinity.service"
        # The unit doesn't inherit this shell's environment, so persist an override.
        if [ -n "${NTP_NIC:-}" ]; then
            pin_cmd="$pin_cmd && mkdir -p $unit_dir/nic-irq-affinity.service.d && printf \"[Service]\nEnvironment=NTP_NIC=%s\n\" \"$NTP_NIC\" > $dropin"
        else
            pin_cmd="$pin_cmd && rm -f $dropin"
        fi
        pin_cmd="$pin_cmd && systemctl daemon-reload && systemctl enable nic-irq-affinity.service && systemctl restart nic-irq-affinity.service"
        offer_fix \
            "$nic cpu 5 IRQ pin:${pin_problem%;}" \
            "sh -c '$pin_cmd'" \
            warn
    fi
fi

# ---------------------------------------------------------------------------
# CLIENTLOGLIMIT (from .env, default 268435456 = 256 MiB) needs headroom on
# an 8 GB Pi; on a much smaller host it could pressure chronyd/the kernel
# page cache. Only a FAIL-worthy sanity check, not a tuning recommendation.
# ---------------------------------------------------------------------------
clientloglimit=268435456
if [ -f "$env_file" ]; then
    file_value=$(grep -E '^CLIENTLOGLIMIT=' "$env_file" 2>/dev/null | tail -n1 | cut -d= -f2-)
    [ -n "$file_value" ] && clientloglimit="$file_value"
fi
if [ "$clientloglimit" -gt 67108864 ] 2>/dev/null; then
    mem_total_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
    if [ "$mem_total_kb" -lt 2097152 ]; then
        fail "CLIENTLOGLIMIT=${clientloglimit} (>64 MiB) but MemTotal is only ${mem_total_kb} kB (<2 GB) - lower CLIENTLOGLIMIT in .env or add RAM"
    else
        info "CLIENTLOGLIMIT=${clientloglimit}, MemTotal=${mem_total_kb} kB (>=2 GB, OK)"
    fi
fi

# ---------------------------------------------------------------------------
# Docker logging driver. Alloy's discovery.docker + loki.source.docker tail
# container stdout via the Docker API, which needs json-file (or local).
# ---------------------------------------------------------------------------
if command -v docker >/dev/null 2>&1; then
    driver=$(docker info --format '{{.LoggingDriver}}' 2>/dev/null || true)
    if [ -z "$driver" ]; then
        warn "could not determine docker LoggingDriver (is the daemon running / permissions ok?)"
    elif [ "$driver" = "json-file" ] || [ "$driver" = "local" ]; then
        info "docker LoggingDriver is $driver"
    else
        fail "docker LoggingDriver is '$driver', expected json-file or local - not auto-fixable: set \"log-driver\": \"json-file\" in /etc/docker/daemon.json and restart docker"
    fi
else
    warn "docker not found, cannot check LoggingDriver"
fi

# ---------------------------------------------------------------------------
# docker gid, for DOCKER_GID in .env (alloy's group_add needs to match the
# host's docker.sock group so it can read it as an unprivileged user).
# ---------------------------------------------------------------------------
if command -v getent >/dev/null 2>&1; then
    docker_gid=$(getent group docker | cut -d: -f3)
    if [ -n "$docker_gid" ]; then
        info "docker group gid: $docker_gid (set DOCKER_GID=$docker_gid in .env)"
    else
        warn "no 'docker' group found via getent"
    fi
else
    warn "getent not found, cannot determine docker gid"
fi

# ---------------------------------------------------------------------------
# hwmon sensor names, to pin the temperature panel query after discovery -
# the Orange Pi's thermal label varies by board/kernel.
# ---------------------------------------------------------------------------
found_hwmon=0
for name_file in /sys/class/hwmon/*/name; do
    [ -e "$name_file" ] || continue
    found_hwmon=1
    hwmon_dir=$(dirname "$name_file")
    info "hwmon: $(basename "$hwmon_dir") name=$(cat "$name_file" 2>/dev/null)"
done
if [ "$found_hwmon" -eq 0 ]; then
    warn "no /sys/class/hwmon/*/name entries found"
fi

# ---------------------------------------------------------------------------
# Host bind-mount directory. ./chrony-data must exist before `docker compose
# up`; the chrony container chowns it itself as root on start. Alloy's state
# is on a tmpfs, nothing to prepare.
# ---------------------------------------------------------------------------
compose_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir="$compose_dir/chrony-data"
if [ ! -d "$dir" ]; then
    if mkdir -p "$dir" 2>/dev/null; then
        info "created $dir"
    else
        warn "could not create $dir - run: mkdir -p $dir"
    fi
fi

exit "$status"
