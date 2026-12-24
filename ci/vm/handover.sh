# shellcheck shell=sh
# shellcheck disable=SC2154,SC2034,SC2015 # (names the driver and its parts share; A && B || fail is a check)
# Sourced by ci/vm.sh for --test handover: it runs inside the driver's shell, with its
# variables and functions; not a script to run alone. The releases are built in cluster.sh.
            # One node, claimed, on disk files only. A pod ticks on it (ci/pod.rs, a container image the
            # node has), and a Job says the machine's boot id (the kernel's, new at every boot).
            more='' # (the nodes' arguments are given: from here $more is what a release's spec adds)
            said() { any GET "/v1/logs/$1/default/$2${3:+?unit=$3}" 2>/dev/null; } # KIND NAME [UNIT]
            ticked() { said "$@" | grep -o 'tick [0-9]*' | tail -n 1 | cut -d ' ' -f 2; }
            process() { said "$@" | grep -o 'tick: process [0-9]* started at [0-9]*' | tail -n 1; }
            # NAME: a Job in a pod says the boot id; into $bootid.
            boot() {
                cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"$1"},"spec":{"retries":0,"template":{"pod":true,"containers":[
  {"name":"boot","image":"kith.test/pod:1","command":["/bin/pod","bootid"]}]}}}]
EOF
                any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Job $1 was not applied"
                waited=0
                until bootid=$(said Job "$1" | grep -o 'bootid: [0-9a-f-]*') && [ ${#bootid} = 44 ]; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 120 ] || fail "the Job $1 did not say the boot id: $(said Job "$1")"
                    sleep 1
                done
                bootid=${bootid#bootid: }
            }
            # N: wait until the pod has ticked N times.
            ticking() {
                waited=0
                until [ "$(ticked Workload ticker tick)" -ge "$1" ] 2>/dev/null; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 300 ] || fail "the pod did not tick $1 times: $(said Workload ticker tick)"
                    sleep 1
                done
            }
            booted() { grep -ac 'Kernel command line' "$work/n1.log"; }
            # (With a Secret as a file, which is in kithd's memory and mounted from there: T-1842.)
            word() { printf '{"apiVersion":"kith.dev/v1","kind":"Secret","metadata":{"name":"word"},"spec":{"data":{"word":"%s"}}}' "$1"; }
            # (The log comes as one line of JSON.)
            held() { said Workload ticker tick | sed 's/\\n/\n/g' | grep '^held '; }
            holding() { # WORD: wait until the pod says that it holds it
                waited=0
                until held | tail -n 1 | grep -qx "held $1"; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 120 ] || fail "the pod does not hold the Secret's file as it is ($1): $(held)"
                    sleep 1
                done
            }
            cat >"$work/apply.json" <<EOF
[$(word one),{"apiVersion":"kith.dev/v1","kind":"Workload","metadata":{"name":"ticker"},"spec":{"replicas":1,"template":{"pod":true,"containers":[
  {"name":"tick","image":"kith.test/pod:1","command":["/bin/pod","tick"],"volumeMounts":[{"secret":"word","path":"/held"}]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the pod was not applied"
            ticking 3
            holding one
            # (A restart starts the pod again: its log then says another process, as the old one's may be there still.)
            again() { # PROCESS: wait until the pod is a process other than that one, ticking
                waited=0
                until [ -n "$(process Workload ticker tick)" ] && [ "$(process Workload ticker tick)" != "$1" ]; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 300 ] || fail "the pod did not start again after the restart: $(said Workload ticker tick)"
                    sleep 1
                done
                ticking 3
            }
            process_was=$(process Workload ticker tick)
            boot boot0
            first_boot=$bootid
            [ "$(booted)" = 1 ] || fail "the node started $(booted) times before any update"

            # A full update first: the image has no header kept for what it runs, so nothing says a
            # kithd-only update is one. The node restarts into slot b, and keeps release a's header there.
            release a 9.0.0 "$(sign a)" a
            until_says "release a taken" "^Done 0 9.0.0 "
            said_in "$work/n1.log" 'kithd: update: 9.0.0 is a full update (a restart): ' || fail "release a was not said to be a full update"
            [ "$(booted)" = 2 ] && [ "$(starts 1 b)" = 1 ] || fail "the node did not restart once, into slot b: $(booted) starts, $(starts 1 b) in slot b"
            again "$process_was"
            boot boot1
            [ "$bootid" != "$first_boot" ] || fail "the boot id did not change over a restart ($bootid): it says nothing"
            boot_id=$bootid

            # The kithd-only release: no restart, so the machine keeps its boot id, the container its
            # process (the pid it says and when it started), and the node says the new version.
            process_was=$(process Workload ticker tick)
            [ -n "$process_was" ] || fail "the pod says no process: $(said Workload ticker tick)"
            ticks=$(ticked Workload ticker tick)
            taken=$(said_count "$work/n1.log" 'of an earlier run still run, or ended while no kithd did' G || true) # (kithd's line for the units it takes back)
            release b 9.0.1 "$(sign b)" b
            until_says "release b (kithd alone) taken" "^Done 0 9.0.1 "
            said_in "$work/n1.log" 'kithd: update: 9.0.1 differs from this system in kithd alone' || fail "release b was not found to differ in kithd alone: $(grep -a 'kithd: update:' "$work/n1.log" | tail -n 3)"
            said_in "$work/n1.log" 'kithd: kith OS 9.0.1 differs in kithd alone: handing over to the kithd staged' || fail "kithd did not hand over: $(grep -a 'kithd: ' "$work/n1.log" | tail -n 5)"
            ! said_in "$work/n1.log" 'kithd: kith OS 9.0.1 is in the other slot: restarting into it' || fail "release b restarted the node"
            ! said_in "$work/n1.log" 'the staged kithd failed within a minute' || fail "the staged kithd failed"
            [ "$(booted)" = 2 ] && [ "$(starts 1 b)" = 1 ] || fail "the machine restarted for a kithd-only release: $(booted) starts"
            [ "$(said_count "$work/n1.log" 'of an earlier run still run, or ended while no kithd did' G)" -gt "$taken" ] || fail "the new kithd took no unit back"
            boot boot2
            [ "$bootid" = "$boot_id" ] || fail "the boot id changed over the hand-over: $boot_id, then $bootid"
            [ "$(process Workload ticker tick)" = "$process_was" ] || fail "the pod's process is not the one it was: $process_was, then $(process Workload ticker tick)"
            ticking $((ticks + 4))
            # (What the new kithd writes, the container of before it reads: they mean the same directory.)
            printf '[%s]' "$(word two)" >"$work/apply.json"
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Secret was not given another word"
            holding two
            [ "$(process Workload ticker tick)" = "$process_was" ] || fail "the pod's process changed while it ticked on"
            echo "vm.sh: handed over to 9.0.1 with the boot id $boot_id and the pod's process ($process_was) kept, $(( $(ticked Workload ticker tick) - ticks )) ticks on" >&2

            # b raised the floor but left the node running a's kernel. It
            # must restart even though c has the same kernel and root digests.
            release c 9.0.2 "$(sign c)" c
            until_says "release c (physical root below the floor) taken" "^Done 0 9.0.2 "
            said_in "$work/n1.log" "kithd: update: 9.0.2 is a full update (a restart): the running system's own release is not proven: kith OS 9.0.0 is older than 9.0.1" || fail "release c did not require a restart for a running slot below the floor"
            said_in "$work/n1.log" 'kithd: kith OS 9.0.2 is in the other slot: restarting into it' || fail "the node did not restart into the other slot for release c"
            [ "$(booted)" = 3 ] && [ "$(starts 1 a)" = 2 ] && [ "$(starts 1 b)" = 1 ] || fail "the node did not restart once into slot a: $(booted) starts, $(starts 1 a) in a, $(starts 1 b) in b"
            again "$process_was"
            boot boot3
            [ "$bootid" != "$boot_id" ] || fail "the boot id did not change over the restart into slot a"
            # Now c's physical slot is trusted. Reach the kernel check itself.
            boot_id=$bootid
            process_was=$(process Workload ticker tick)
            [ -n "$process_was" ] || fail "no pod process before release d"
            release d 9.0.3 "$(sign d)" d
            until_says "release d (another kernel) taken" "^Done 0 9.0.3 "
            said_in "$work/n1.log" 'kithd: update: 9.0.3 is a full update (a restart): the kernel image differs' || fail "release d did not require a restart for its kernel"
            said_in "$work/n1.log" 'kithd: kith OS 9.0.3 is in the other slot: restarting into it' || fail "the node did not restart for release d"
            [ "$(booted)" = 4 ] && [ "$(starts 1 a)" = 2 ] && [ "$(starts 1 b)" = 2 ] || fail "the node did not restart once into slot b for release d"
            again "$process_was"
            boot boot4
            [ "$bootid" != "$boot_id" ] || fail "release d did not change the boot id"
            if [ -n "${KITH_NODE_SPLIT:-}" ]; then
                # (Four starts of the machine and one hand-over.)
                parts=$(said_count "$work/n1.log" 'kithd: two processes (--split): the serving part is confined' G)
                [ "$parts" -ge 5 ] || fail "the node was two processes $parts times, not at each of its five starts"
                ! said_in "$work/n1.log" 'going on as ONE process' || fail "the node went on as one process"
                echo "vm.sh: (the node was two processes at each start: $parts)" >&2
            fi
            ! grep -al 'Kernel panic' "$work"/n?.log || fail "a kernel panicked"
            echo "vm.sh: ok: one node on disk files: a full release restarted it into slot b; a release that differs in kithd alone was handed over to with the boot id and the pod's process kept (it says 9.0.1, as the node does, with no restart); the version floor required a restart into slot a; another kernel required a restart into slot b"
            exit 0
