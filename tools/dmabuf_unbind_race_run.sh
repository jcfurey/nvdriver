#!/bin/sh
# GPU-removal race of the dma-buf export (tools/dmabuf_unbind_race_test.py). With nvidia_rs bound to the GPU:
#   sudo LIB=<dir of libcuda.so.1> PY=<python with fastsafetensors> NV_RS_FASTSAFETENSORS=<its checkout> \
#        BDF=0000:01:00.0 HOLD=5 sh tools/dmabuf_unbind_race_run.sh <file of >= 256 MiB on an NVMe>
# HOLD: seconds the revoke is kept waiting on a fence (needs CONFIG_SW_SYNC and debugfs; 0 skips the fence).
# A sw_sync fence taints the kernel with L (TAINT_SOFTLOCKUP, sw_sync_ioctl_create_fence) though nothing locks up.
# Unbinds nvidia_rs from the GPU (its PCI remove path) while an io_uring reader, an RM-call loop and an export loop
# run, then prints the timeline and the kernel log. The GPU stays unbound: reboot afterwards. Results:
# target/unbind_race/.
REPO=$(cd "$(dirname "$0")/.." && pwd)
F=${1:?usage: dmabuf_unbind_race_run.sh <file>}
: "${LIB:?set LIB to the directory of libcuda.so.1}"
BDF=${BDF:-0000:01:00.0}
PY=${PY:-python3}
D=$REPO/target/unbind_race
cd "$REPO" || exit 1
[ -e /sys/bus/pci/drivers/nvidia_rs/$BDF ] || { echo "nvidia_rs is not bound to $BDF" >&2; exit 1; }
rm -rf "$D"; mkdir -p "$REPO/target"; mkdir -m 755 "$D" || exit 1
now() { date +%s.%N; }
now > "$D/start"
ROLES="reader rmcall exporter"
[ "${HOLD:-5}" != 0 ] && ROLES="$ROLES holder"
[ "${HOLD:-5}" = 0 ] || [ -e /sys/kernel/debug/sync/sw_sync ] || { echo "no /sys/kernel/debug/sync/sw_sync (CONFIG_SW_SYNC)" >&2; exit 1; }
PIDS=
for role in $ROLES; do
    timeout -k 5 300 python3 tools/rmapi_namespace_launcher.py --gpu-node 0=/dev/nvidia-rs-rmapi-gpu0 --bdf 0=$BDF \
        -- env LD_LIBRARY_PATH=$LIB HOLD="${HOLD:-5}" NV_RS_FASTSAFETENSORS="${NV_RS_FASTSAFETENSORS:-}" "$PY" "$REPO/tools/dmabuf_unbind_race_test.py" $role "$D" "$F" $LIB/libcuda.so.1 \
        > "$D/$role.out" 2>&1 &
    PIDS="$PIDS $!"
done
running() { for p in $PIDS; do kill -0 "$p" 2>/dev/null && return 0; done; return 1; }
all_running() { for p in $PIDS; do kill -0 "$p" 2>/dev/null || return 1; done; }
i=0
all_ready() { for role in $ROLES; do [ -e "$D/ready.$role" ] || return 1; done; }
while [ $i -lt 60 ] && ! all_ready; do
    sleep 1; i=$((i + 1))
done
[ $i -lt 60 ] || { echo "the test processes did not start" >&2; touch "$D/stop"; wait $PIDS; cat "$D"/*.out; exit 1; }
sleep 3
all_running || { echo "a test process exited before the unbind" >&2; touch "$D/stop"; wait $PIDS; cat "$D"/*.out; exit 1; }
now > "$D/unbind_start"
( echo $BDF > /sys/bus/pci/drivers/nvidia_rs/unbind; echo $? > "$D/unbind_rc"; now > "$D/unbind_end" ) &
i=0
LIMIT=$(( ${HOLD:-5} + 20 ))
while [ $i -lt $LIMIT ] && [ ! -e "$D/unbind_end" ]; do sleep 1; i=$((i + 1)); done
if [ ! -e "$D/unbind_end" ]; then
    now > "$D/stop_forced"
    echo "unbind still running after $LIMIT s: telling the test processes to stop"
fi
touch "$D/stop"
# The unbind writer is never waited for: a removal that does not return must still be reported.
i=0
while [ $i -lt 60 ] && { [ ! -e "$D/unbind_end" ] || running; }; do sleep 1; i=$((i + 1)); done
FAILED=
[ -e "$D/unbind_end" ] || FAILED="the unbind did not return"
[ "$(cat "$D/unbind_rc" 2>/dev/null)" = 0 ] || [ -n "$FAILED" ] || FAILED="the unbind failed"
running && { echo "test processes still running 60 s after the stop: not waiting for them"; FAILED="${FAILED:-test processes stuck}"; }
for p in $PIDS; do
    kill -0 "$p" 2>/dev/null && continue
    wait "$p" || FAILED="${FAILED:-a test process failed (see the EXCEPTION lines)}"
done
chmod -R a+r "$D"
python3 - "$D" <<'PYEOF'
import os, sys
d = sys.argv[1]
def t(n):
    p = os.path.join(d, n)
    return float(open(p).read()) if os.path.exists(p) else None
s, u0, u1, forced = t("start"), t("unbind_start"), t("unbind_end"), t("stop_forced")
rc = open(os.path.join(d, "unbind_rc")).read().strip() if os.path.exists(os.path.join(d, "unbind_rc")) else "?"
print(f"unbind: {'returned rc=' + rc + f' after {(u1 - u0) * 1000:.0f} ms' if u1 else 'DID NOT RETURN (stuck)'}"
      + (f"; test processes told to stop at +{(forced - u0) * 1000:.0f} ms" if forced else ""))
for role in ("holder", "reader", "rmcall", "exporter"):
    print(f"--- {role} (times relative to the unbind)")
    p = os.path.join(d, role + ".log")
    for line in open(p) if os.path.exists(p) else []:
        ts, _, rest = line.partition(" ")
        if float(ts) >= u0 - 1 or "EXCEPTION" in rest or rest.startswith(("exported", "ready")):
            print(f"  {(float(ts) - u0) * 1000:+9.1f} ms  {rest.rstrip()[:200]}")
PYEOF
echo "--- kernel log"
journalctl -k -b --no-pager | grep -q "locking correctness validator" && echo "lockdep is off in this boot: no lockdep claim from this run"
journalctl -k --since "@$(cut -d. -f1 "$D/start")" --no-pager | grep -E "KASAN|lockdep|locking correctness|circular|hung_task|blocked for more|BUG:|WARNING:|Oops|nvidia_rs.*(remov|revok|dmabuf)" | cut -c1-240 | tail -40
[ -z "$FAILED" ] || { echo "FAIL: $FAILED" >&2; exit 1; }
