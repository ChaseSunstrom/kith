# shellcheck shell=sh
# shellcheck disable=SC2154 # (sourced by the guest driver)
# A kernel with no root prints its log and stops. The output must come from
# the VM unit's serial device, not from the outer node's own boot console.
cat >"$work/apply.json" <<'EOF'
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"boot"},"spec":{
  "retries":0,"timeoutSeconds":90,"template":{"restartPolicy":"never","vms":[
    {"name":"machine","kernel":"/var/lib/kith/tools/guest","memory":"192Mi","cpus":1,
     "cmdline":"console=ttyS0 loglevel=7 panic=-1 kith.test=nested"}
  ]}}}]
EOF
any POST /v1/apply "$work/apply.json" >/dev/null || fail 'the VM Job was not applied'
waited=0
until line=$(units Job boot) && case $line in *' succeeded'* | *' failed'*) true ;; *) false ;; esac; do
    waited=$((waited + 1))
    [ "$waited" -lt 110 ] || fail "the VM Job did not finish: $line"
    sleep 1
done
any GET '/v1/logs/Job/default/boot?unit=machine' >"$work/console" || fail "no VM unit log: $line"
if ! grep -q 'Linux version' "$work/console" || ! grep -q 'kith.test=nested' "$work/console"; then
    any GET '/v1/logs/Job/default/boot?unit=machine&stderr=true' >&2 || true
    fail "no guest kernel in the VM unit log: $line"
fi
case $line in *' succeeded'*) ;; *) fail "the VM Job failed: $line" ;; esac
echo 'vm.sh: vms: a VM unit on kith OS booted its own kernel under nested KVM and logged its serial output'
exit 0
