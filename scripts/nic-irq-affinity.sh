#!/bin/sh
# nic-irq-affinity.sh [interface] [cpu]: pin a NIC's IRQ(s) to one CPU.
# Interface defaults to $NTP_NIC, else the default route's; cpu defaults to 5.
# Exits non-zero if no IRQ was found or any write failed.
set -u

nic="${1:-${NTP_NIC:-}}"
cpu="${2:-5}"

if [ -z "$nic" ]; then
    nic=$(ip -o route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
fi
if [ -z "$nic" ]; then
    echo "nic-irq-affinity: no default-route interface found" >&2
    exit 1
fi

# A whole field equal to the interface, or starting "<nic>-" / "<nic>:".
irqs=$(awk -v nic="$nic" '$1 ~ /^[0-9]+:$/ {
    for (i = 2; i <= NF; i++) {
        f = $i
        sub(/,$/, "", f)
        if (f == nic || index(f, nic "-") == 1 || index(f, nic ":") == 1) {
            sub(/:$/, "", $1)
            print $1
            break
        }
    }
}' /proc/interrupts)
if [ -z "$irqs" ]; then
    echo "nic-irq-affinity: no IRQ found for $nic in /proc/interrupts" >&2
    exit 1
fi

status=0
for irq in $irqs; do
    if echo "$cpu" > "/proc/irq/$irq/smp_affinity_list"; then
        echo "nic-irq-affinity: $nic IRQ $irq pinned to cpu $cpu"
    else
        echo "nic-irq-affinity: failed to pin $nic IRQ $irq to cpu $cpu" >&2
        status=1
    fi
done
exit "$status"
