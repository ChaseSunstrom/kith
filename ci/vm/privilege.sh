# shellcheck shell=sh
# shellcheck disable=SC2154 # (names the driver and its parts share)
# Sourced by ci/vm.sh for --test privilege: it runs inside the driver's shell, with its
# variables and functions; not a script to run alone.
            # One node started with --split (docs/adr-privilege.md). The serving part's confinement,
            # held to what it says: `kithd confine-probe DIR` (an exec unit, so as root) opens a
            # listener and a file in DIR, confines itself as the serving part does, then reads its own
            # status and mountinfo and tries what it must not do. With the filter, and with
            # --no-filter (which leaves the filter alone and nothing else). The live serving part has the
            # same status. Then each of the two processes is killed with a pod running: both are started
            # again, and the pod's process is the same.
            # Last the machine starts without the flag, and with it again: what the pod keeps in its
            # Volume, written by an exec in it each time, is there in both.
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"confined"},"spec":{"retries":0,"template":{"exec":[
  {"name":"probe","command":["/proc/1/exe","confine-probe","/var/lib/kith/confined"]}]}}},
 {"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"unfiltered"},"spec":{"retries":0,"template":{"exec":[
  {"name":"probe","command":["/proc/1/exe","confine-probe","/var/lib/kith/unfiltered","--no-filter"]}]}}},
 {"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"holding"},"spec":{"retries":0,"template":{"exec":[
  {"name":"probe","command":["/proc/1/exe","confine-probe","/var/lib/kith/holding","--hold-dir"]}]}}},
 {"apiVersion":"kith.dev/v1","kind":"Volume","metadata":{"name":"ticks"},"spec":{"node":"n1","path":"ticks"}},
 {"apiVersion":"kith.dev/v1","kind":"Workload","metadata":{"name":"ticker"},"spec":{"replicas":1,"template":{"pod":true,"containers":[
  {"name":"tick","image":"kith.test/pod:1","command":["/bin/pod","tick"],"volumeMounts":[{"volume":"ticks","path":"/data"}]}]}}},
 {"apiVersion":"kith.dev/v1","kind":"Workload","metadata":{"name":"short"},"spec":{"replicas":1,"template":{"pod":true,"containers":[
  {"name":"tick","image":"kith.test/pod:1","command":["/bin/pod","tick","3"]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the probes and the pod were not applied"
            # JOB: what its probe said, one line each, with the tabs of the kernel's text spaces.
            probed() { any GET "/v1/logs/Job/default/$1" 2>/dev/null | sed 's/\\n/\n/g; s/\\t/ /g'; }
            for job in confined unfiltered; do
                waited=0
                until probed "$job" | grep -q 'confine: filter'; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 120 ] || fail "the probe $job did not finish: $(probed "$job" | head -n 20) $(units Job "$job")"
                    sleep 1
                done
                probed "$job" >"$work/$job.said"
                # (What it is, from the kernel: a user and a group that are not 0 and no other group, no
                # capability in any set, no_new_privs, and the filter, in "$job" it asked for.)
                for id in Uid Gid; do
                    [ "$(grep -o "confine: status $id: [0-9 ]*" "$work/$job.said" | tr -s ' ' | sed 's/ *$//')" = "confine: status $id: 4100 4100 4100 4100" ] || fail "$job: $id is not the serving part's alone: $(grep "status $id" "$work/$job.said")"
                done
                ! grep 'confine: status Groups:' "$work/$job.said" | grep -q '[0-9]' || fail "$job: it kept a group: $(grep 'status Groups' "$work/$job.said")"
                for set in CapInh CapPrm CapEff CapBnd CapAmb; do
                    [ "$(grep -o "confine: status $set: [0-9a-f]*" "$work/$job.said" | cut -d ' ' -f 4)" = 0000000000000000 ] || fail "$job: $set is not empty: $(grep "status $set" "$work/$job.said")"
                done
                [ "$(grep -o 'confine: status NoNewPrivs: [0-9]' "$work/$job.said" | cut -d ' ' -f 4)" = 1 ] || fail "$job: no_new_privs is not set"
                # (Its mounts: its root, its state directory and /proc, and no other.)
                mounts=$(grep -o 'confine: mountinfo .*' "$work/$job.said" | awk '{print $7}' | sort | tr '\n' ' ')
                [ "$mounts" = "/ /proc /var/lib/kith/$job " ] || fail "$job: its mounts are not its own state directory's alone: $mounts"
                # (Its root lists proc and var, and nothing else: the state directory's path is its way in.)
                [ "$(grep -ao 'confine: root \[[^]]*\]' "$work/$job.said" | cut -d ' ' -f 3- | tr -d '\\')" = '["proc", "var"]' ] || fail "$job: its root is not proc and var alone: $(grep -a 'confine: root ' "$work/$job.said")"
                # (Its state directory's mount: nosuid, nodev, noexec.)
                grep "confine: mountinfo .* /var/lib/kith/$job " "$work/$job.said" | awk '{print $8}' | grep -q 'noexec' || fail "$job: its state directory is mounted with exec: $(grep "mountinfo .* /var/lib/kith/$job " "$work/$job.said")"
                for held in 'serves ok' 'setuid refused' 'capability refused' 'disk refused' 'hardlink refused' 'mount refused' 'procs refused \[\]' 'proc-global refused'; do
                    grep -q "confine: $held" "$work/$job.said" || fail "$job: not '$held': $(grep -a 'confine: ' "$work/$job.said" | grep -v 'mountinfo\|status')"
                done
            done
            # (A directory of the node open when it confines: refused, before anything is changed.)
            waited=0
            until probed holding | grep -q 'confine: hold'; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "the probe holding did not finish: $(probed holding | head -n 20) $(units Job holding)"
                sleep 1
            done
            probed holding | grep -q 'confine: hold refused' || fail "holding: a directory held open was not refused: $(probed holding | head -n 20)"
            [ "$(grep -o 'confine: status Seccomp: [0-9]' "$work/confined.said" | cut -d ' ' -f 4)" = 2 ] || fail "confined: the filter is not on"
            grep -q 'confine: filter refused' "$work/confined.said" || fail "confined: a call outside the filter was not refused"
            # (The calls it lets through in part: a clone that makes a namespace of each kind, or a process
            # of its own that would outlive it, the tie to its root part taken off, clone3, TIOCSTI.)
            for held in 'clone refused' 'fork refused' 'untie refused' 'clone3 refused' 'ioctl refused' 'socket refused'; do
                grep -q "confine: $held" "$work/confined.said" || fail "confined: not '$held': $(grep -a 'confine: ' "$work/confined.said" | grep 'clone\|ioctl\|socket')"
            done
            # (Without the filter the same clones are made, each with a user namespace: so the filter
            # is what refused them above, not a kernel that refuses a process with no capability.)
            grep -q 'confine: clone made' "$work/unfiltered.said" || fail "unfiltered: the namespaces were not made without the filter, so the refusal above shows nothing: $(grep -a 'confine: clone' "$work/unfiltered.said")"
            [ "$(grep -o 'confine: status Seccomp: [0-9]' "$work/unfiltered.said" | cut -d ' ' -f 4)" = 0 ] || fail "unfiltered: a filter is on with --no-filter"
            grep -q 'confine: filter off' "$work/unfiltered.said" || fail "unfiltered: it did not say the filter is off"
            echo "vm.sh: the confined process: $(grep -o 'confine: \(setuid\|capability\|disk\|mount\|filter\|clone3\|clone\|fork\|untie\|ioctl\|socket\|procs\|proc-global\) [a-z]*' "$work/confined.said" | cut -d ' ' -f 2- | tr '\n' ';')" >&2
            # The live serving part, which answered all of the above: the same words of the kernel's.
            said_in "$work/n1.log" 'kithd: two processes (--split): the serving part is confined' || fail "kithd is not two processes: $(grep -a 'split' "$work/n1.log" | tail -n 5)"
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"live"},"spec":{"retries":0,"template":{"exec":[
  {"name":"status","command":["/var/lib/kith/tools/pod","status","kithd-serving"]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Job that reads the serving part's status was not applied"
            waited=0
            until probed live | grep -q 'status: Seccomp:'; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "no process kithd-serving was found: $(probed live | head -n 20) $(units Job live)"
                sleep 1
            done
            probed live >"$work/live.said"
            for held in 'Uid: 4100 4100 4100 4100' 'Gid: 4100 4100 4100 4100' 'CapInh: 0000000000000000' \
                'CapPrm: 0000000000000000' 'CapEff: 0000000000000000' 'CapBnd: 0000000000000000' \
                'CapAmb: 0000000000000000' 'NoNewPrivs: 1' 'Seccomp: 2' 'parent: kithd'; do
                grep -q "status: $held" "$work/live.said" || fail "the live serving part: not '$held': $(grep 'status: ' "$work/live.said" | tr '\n' ';')"
            done
            ! grep 'status: Groups:' "$work/live.said" | grep -q '[0-9]' || fail "the live serving part kept a group: $(grep 'status: Groups' "$work/live.said")"
            # (The first process of a PID namespace of its own: with it ends whatever is in there.)
            grep -q 'status: NSpid: [0-9]* 1$' "$work/live.said" || fail "the live serving part is not the first of its own PID namespace: $(grep 'NSpid' "$work/live.said")"
            # The root part killed under a pod: both are started again, and the pod goes on as the same process.
            # (What kills runs on for a while: one that ended while no kithd ran is run again, and would kill again.)
            said() { any GET "/v1/logs/$1/default/$2${3:+?unit=$3}" 2>/dev/null; }
            waited=0
            until [ "$(said Workload ticker tick | grep -o 'tick [0-9]*' | wc -l)" -ge 3 ]; do
                waited=$((waited + 1))
                [ "$waited" -lt 300 ] || fail "the pod did not tick: $(said Workload ticker tick)"
                sleep 1
            done
            # A container that ends is started again, and its log goes on: the serving part opens again what
            # is its container's user's by then.
            waited=0
            until [ "$(said Workload short tick | grep -o 'tick: process' | wc -l)" -ge 2 ]; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "a container that ended was not started again into its log: $(units Workload short) $(said Workload short tick)"
                sleep 1
            done
            before=$(said Workload ticker tick | grep -o 'tick: process [0-9]* started at [0-9]*')
            [ "$(printf '%s\n' "$before" | wc -l)" = 1 ] || fail "the pod did not say once which process it is: $before"
            booted=$(grep -ac 'Kernel command line' "$work/n1.log")
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"strike"},"spec":{"retries":0,"template":{"exec":[
  {"name":"kill","command":["/var/lib/kith/tools/pod","kill","1","30"]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Job that kills kithd was not applied"
            waited=0
            until said_in "$work/n1.log" 'kithd: init: kithd ended'; do
                waited=$((waited + 1))
                [ "$waited" -lt 1200 ] || fail "kithd was not killed: $(grep -a 'kill' "$work/n1.log" | tail -n 3)"
                sleep 0.1
            done
            ended=$(date +%s%N)
            until patience=1 api 1 GET /v1/resources >/dev/null 2>&1; do
                [ $(($(date +%s%N) - ended)) -lt 30000000000 ] || fail "kithd did not serve again within 30 s of its end"
                sleep 0.05
            done
            [ "$(grep -ac 'Kernel command line' "$work/n1.log")" = "$booted" ] || fail "the machine restarted when kithd was killed"
            waited=0
            until [ "$(said Workload ticker tick | grep -o 'tick [0-9]*' | tail -n 1 | cut -d ' ' -f 2)" -gt 3 ] 2>/dev/null; do
                waited=$((waited + 1))
                [ "$waited" -lt 60 ] || fail "the pod did not tick on after kithd was killed"
                sleep 1
            done
            [ "$(said Workload ticker tick | grep -o 'tick: process [0-9]* started at [0-9]*')" = "$before" ] || fail "the pod's process was not the same after kithd was killed"
            # The serving part killed alone: the root part goes on and starts another (T-0568).
            [ "$(said_count "$work/n1.log" 'kithd: two processes (--split): the serving part is confined' G)" -ge 2 ] || fail "kithd was not two processes again after it was killed"
            ends=$(said_count "$work/n1.log" 'kithd: init: kithd ended' G)
            # (Not in the first ten seconds of a kithd, `GOOD` in init.rs: till its slot is called good both parts
            # end together, so that a system that fails at once is not taken for one that runs.)
            sleep 20
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"strikeserving"},"spec":{"retries":0,"template":{"exec":[
  {"name":"kill","command":["/var/lib/kith/tools/pod","kill","1","30","kithd-serving"]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Job that kills the serving part was not applied"
            waited=0
            until said_in "$work/n1.log" 'kithd: the serving part runs again, confined'; do
                waited=$((waited + 1))
                [ "$waited" -lt 1200 ] || fail "no other serving part was started: $(grep -a 'serving part' "$work/n1.log" | tail -n 3)"
                sleep 0.1
            done
            said_in "$work/n1.log" 'kithd: the serving part ended (signal: 9' || fail "a serving part was started, but not after one that was killed: $(grep -a 'kithd' "$work/n1.log" | tail -n 5)"
            ended=$(date +%s%N)
            until patience=1 api 1 GET /v1/resources >/dev/null 2>&1; do
                [ $(($(date +%s%N) - ended)) -lt 30000000000 ] || fail "kithd did not serve again within 30 s of its serving part's end"
                sleep 0.05
            done
            [ "$(said_count "$work/n1.log" 'kithd: init: kithd ended' G)" = "$ends" ] || fail "the root part ended with its serving part: $(grep -a 'kithd' "$work/n1.log" | tail -n 5)"
            [ "$(grep -ac 'Kernel command line' "$work/n1.log")" = "$booted" ] || fail "the machine restarted when the serving part ended"
            ticks=$(said Workload ticker tick | grep -o 'tick [0-9]*' | tail -n 1 | cut -d ' ' -f 2)
            waited=0
            until [ "$(said Workload ticker tick | grep -o 'tick [0-9]*' | tail -n 1 | cut -d ' ' -f 2)" -gt "$ticks" ] 2>/dev/null; do
                waited=$((waited + 1))
                [ "$waited" -lt 60 ] || fail "the pod did not tick on after the serving part ended"
                sleep 1
            done
            [ "$(said Workload ticker tick | grep -o 'tick: process [0-9]* started at [0-9]*')" = "$before" ] || fail "the pod's process was not the same after the serving part ended"
            # A serving part that was taken: it puts a link to nothing where a directory of its own was, so that
            # its files cannot be given to the next, and ends itself. The next start does its work all the same,
            # and the node is never one process with root by itself.
            two='kithd: two processes (--split): the serving part is confined'
            another='kithd: the serving part runs again, confined'
            starts=$(said_count "$work/n1.log" "$another" G)
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"plant"},"spec":{"retries":0,"template":{"exec":[
  {"name":"plant","command":["/var/lib/kith/tools/pod","plant","/var/lib/kith/blobs","/nonexistent/x"]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Job that plants a link was not applied"
            waited=0
            until [ "$(said_count "$work/n1.log" "$another" G)" -gt "$starts" ]; do
                waited=$((waited + 1))
                [ "$waited" -lt 600 ] || fail "no serving part started again over a link where a directory was: $(grep -a 'kithd' "$work/n1.log" | tail -n 8)"
                ! said_in "$work/n1.log" 'going on as ONE process' || fail "a link the serving part left made the node one process with root"
                sleep 0.1
            done
            said_in "$work/n1.log" 'kithd: /var/lib/kith/blobs: made by the serving part' || fail "the link was not moved aside: $(grep -a 'serving part' "$work/n1.log" | tail -n 5)"
            waited=0
            until patience=1 api 1 GET /v1/resources >/dev/null 2>&1; do
                waited=$((waited + 1))
                [ "$waited" -lt 600 ] || fail "kithd did not serve again after a link was left where a directory was"
                sleep 0.05
            done
            # That Job ended while no serving part ran: the next is told how, and it is not run a second time.
            waited=0
            until units Job plant | grep -q succeeded; do
                waited=$((waited + 1))
                [ "$waited" -lt 60 ] || fail "the Job plant, which ended while no serving part ran, did not succeed: $(units Job plant)"
                sleep 1
            done
            [ "$(said_count "$work/n1.log" 'kithd: /var/lib/kith/blobs: made by the serving part' G)" = 1 ] || fail "the Job plant was run again: $(grep -a 'made by the serving part' "$work/n1.log")"
            # What a container of another user is given and only reads: a Volume with many files of root's, which are
            # given it by a request of their own before it is made; and a ConfigMap's files, whole and one alone,
            # which are its own to read, no container's to write, and change while it runs.
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"litter"},"spec":{"retries":0,"template":{"exec":[
  {"name":"litter","command":["/var/lib/kith/tools/pod","litter","/var/lib/kith/volumes/default/big/data","2000"]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Job that fills a Volume was not applied"
            waited=0
            until probed litter | grep -q 'litter: 2000 files'; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "the Volume was not filled: $(probed litter | head -n 5) $(units Job litter)"
                sleep 1
            done
            settings() { # TEXT: the ConfigMap, which says it
                printf '[{"apiVersion":"kith.dev/v1","kind":"ConfigMap","metadata":{"name":"settings"},"spec":{"data":{"motd":"%s"}}}]' "$1" >"$work/apply.json"
                any POST /v1/apply "$work/apply.json" >/dev/null || fail "the ConfigMap was not applied"
            }
            settings one
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Volume","metadata":{"name":"big"},"spec":{"node":"n1","path":"data"}},
 {"apiVersion":"kith.dev/v1","kind":"Workload","metadata":{"name":"given"},"spec":{"replicas":1,"template":{"pod":true,"containers":[
  {"name":"big","image":"kith.test/pod:1","runAsUser":1234,"command":["/bin/pod","count","/data"],"volumeMounts":[{"volume":"big","path":"/data"}]},
  {"name":"told","image":"kith.test/pod:1","runAsUser":1234,"command":["/bin/pod","tell","/conf","/one"],"volumeMounts":[
   {"configMap":"settings","path":"/conf"},{"configMap":"settings","path":"/one","subPath":"motd"}]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the pod of another user was not applied"
            waited=0
            until said Workload given big | grep -q 'began: step 1' && said Workload given told | grep -q 'tell: watching'; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "the pod of another user did not get its Volume and its files: $(units Workload given) $(said Workload given big | tail -c 600) $(said Workload given told | tail -c 600)"
                sleep 1
            done
            said Workload given told | sed 's/\\n/\n/g' >"$work/told.said"
            # (The one file alone is refused by its mode, 0444 and root's, before its mount is asked; both are `ro`.)
            for held in 'tell: mount /conf .* ro write Err(ReadOnlyFilesystem)' 'tell: mount /one .* ro write Err(PermissionDenied)' \
                'tell: file /conf/motd .* one' 'tell: file /one .* one'; do
                grep -q "$held" "$work/told.said" || fail "the files of a ConfigMap in a pod: not '$held': $(grep 'tell: ' "$work/told.said" | tr '\n' ';')"
            done
            settings two
            waited=0
            until said Workload given told | sed 's/\\n/\n/g' | grep -q 'tell: file /conf/motd .* two'; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "a ConfigMap changed, and not its files in the pod: $(said Workload given told | tail -c 600)"
                sleep 1
            done
            # A program run in the pod, which counts in its Volume how often it was run. (By a kith with TLS to a
            # node, which the plain one has not: in a folder of its own.)
            cargo build -q --manifest-path "$root/Cargo.toml" --target-dir "$root/target/remote" -p kith-cli --features remote >&2 || fail "no kith with TLS to a node"
            mkdir -p "$work/root"
            cp "$work/ca.pem" "$work/root/ca.crt" && cp "$work/cert.pem" "$work/root/root.crt"
            (umask 077 && cp "$work/key.pem" "$work/root/root.key")
            counts() { # STEP: the exec's answer, asked until the pod is there to run it in
                waited=0
                until counted=$("$root/target/remote/debug/kith" --server "127.0.0.1:$((port + 1))" --identity "$work/root" exec ticker-0 -- /bin/pod count /data 2>&1) && [ -n "$counted" ]; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 120 ] || fail "nothing ran in the pod: $counted $(units Workload ticker)"
                    sleep 1
                done
                case $counted in
                *": step $1") echo "vm.sh: an exec in the pod says: $counted" >&2 ;;
                *) fail "the pod's Volume is not as it was left: not step $1: $counted" ;;
                esac
            }
            counts 1
            # kithd's own state is no Volume's directory, whoever asks (T-1847): not itself, a part of it, what
            # holds it, or another Volume by its path. A directory of the node's that is none of these is given.
            asks() { # NAME PATH: a pod of kith-system with that directory of the node's
                cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Volume","metadata":{"name":"$1","namespace":"kith-system"},"spec":{"node":"n1","path":"$2"}},
 {"apiVersion":"kith.dev/v1","kind":"Workload","metadata":{"name":"$1","namespace":"kith-system"},"spec":{"replicas":1,"template":{"pod":true,"containers":[
  {"name":"tell","image":"kith.test/pod:1","command":["/bin/pod","tell","/given"],"volumeMounts":[{"volume":"$1","path":"/given"}]}]}}}]
EOF
                any POST /v1/apply "$work/apply.json" >/dev/null || fail "the pod $1 of kith-system was not applied"
            }
            asks own-state /var/lib/kith
            asks own-keys /var/lib/kith/pki
            asks own-above /var/lib
            asks own-volume /var/lib/kith/volumes/default/big
            asks other /run/other
            for asked in own-state own-keys own-above own-volume; do
                waited=0
                until units Workload "$asked" | grep -q -- '--node-policy own-state'; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 120 ] || fail "kithd's own state was not refused to a pod ($asked): $(units Workload "$asked")"
                    sleep 1
                done
                ! any GET "/v1/logs/Workload/kith-system/$asked" 2>/dev/null | grep -q 'tell: ' || fail "a pod ran with kithd's own state ($asked)"
            done
            waited=0
            until any GET /v1/logs/Workload/kith-system/other 2>/dev/null | grep -q 'tell: mount /given'; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "a directory of the node's own was not given: $(units Workload other)"
                sleep 1
            done
            echo "vm.sh: kithd's own state asked for: $(units Workload own-above)" >&2
            for asked in own-state own-keys own-above own-volume other; do
                api 1 DELETE "/v1/resources/Workload/kith-system/$asked" >/dev/null || fail "the pod $asked was not deleted"
            done
            # (What killed kithd is over: a start of the machine would run it again.)
            for job in strike strikeserving plant litter; do
                api 1 DELETE "/v1/resources/Job/default/$job" >/dev/null || fail "the Job $job was not deleted"
            done
            # MORE: the machine stopped as by its power button, and started with these arguments.
            again() {
                echo 'sendkey ctrl-alt-delete' | socat - "unix-connect:$work/keys1" >/dev/null || fail "QEMU's monitor of n1 did not answer"
                waited=0
                until said_in "$work/n1.log" 'reboot: Restarting system'; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 600 ] || fail "kithd did not restart the machine when told: $(tail -n 5 "$work/n1.log")"
                    sleep 0.2
                done
                ! grep -a 'the serving part has not stopped' "$work/n1.log" || fail "the serving part was killed for not stopping"
                echo quit | socat - "unix-connect:$work/keys1" >/dev/null 2>&1 || true
                # shellcheck disable=SC2086 # (a list)
                wait $vms || true
                cp "$work/n1.log" "$work/n1-before-$2.log"
                vms=''
                more=$1 node 1 --claim
                waited=0
                until api 1 GET /v1/resources >/dev/null 2>&1; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 300 ] || fail "n1 did not serve with '$1': $(tail -n 5 "$work/n1.log")"
                    sleep 1
                done
            }
            again --mesh one
            counts 2
            ! said_in "$work/n1.log" "$two" || fail "kithd is two processes with no --split"
            again '--mesh --split' two
            counts 3
            said_in "$work/n1.log" "$two" || fail "kithd is not two processes again: $(grep -a 'split' "$work/n1.log" | tail -n 5)"
            # (A start with nothing planted moves nothing aside, and root's reserve of the disk is the serving part's too.)
            ! grep -a 'made by the serving part' "$work/n1.log" || fail "what is the node's own was moved aside at a plain start"
            said_in "$work/n1.log" "is the serving part's too (resgid=4100)" || fail "the serving part has no part in what the disk keeps back: $(grep -a 'keeps back' "$work/n1.log")"
            [ -n "$(said Workload ticker tick | grep -o 'tick: process [0-9]* started at [0-9]*')" ] || fail "the pod says nothing to the log after the way there and back"
            # NODE FIELD: what that Node says of itself: `at`, where it is; or a field of its mesh.
            node_says() {
                any GET /v1/resources 2>/dev/null | python3 -c '
import json, sys
try:
    found = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
found = found if isinstance(found, list) else found.get("resources", found.get("items", []))
for r in found:
    if r["kind"] == "Node" and r["metadata"]["name"] == sys.argv[1]:
        status = r.get("status") or {}
        print((status.get("lan") or status.get("address")) if sys.argv[2] == "at" else (status.get("mesh") or {}).get(sys.argv[2]) or "-")
' "$1" "$2"
            }
            # A node that is where its lease says, then with another one: the cards are the root part's, and
            # what the cluster has of the node is the serving part's to say.
            # (A second card has a link and no DHCP server: it is waited for two minutes, the first time. The next
            # address is that of the card on record, at once.)
            for leased in 10.0.2.50 10.0.2.51; do
                again '--mesh --split' "$leased"
                said_in "$work/n1.log" "$two" || fail "kithd is not two processes with an address by DHCP"
                waited=0
                until [ "$(node_says n1 at)" = "$leased:7443" ]; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 240 ] || fail "n1 has the lease $leased and says it is at $(node_says n1 at): $(grep -a 'DHCP\|address' "$work/n1.log" | tail -n 5)"
                    sleep 1
                done
            done
            leased=''
            # People on a node of two processes (T-1092): the root part makes the device, and takes who is on
            # it from the serving part; what it could not do of that is in the Node's status.
            again '--mesh --split --people' people
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"AccessLevel","metadata":{"name":"guest"},"spec":{"services":["*"],"api":true,"internet":true,"dns":"10.0.2.3"}},
 {"apiVersion":"kith.dev/v1","kind":"RemotePeer","metadata":{"name":"phone"},"spec":{"node":"n1","level":"guest","publicKey":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "a person's device was not applied"
            people() { # what the store has of the people: the device's key, the phone's address, what n1 left out
                any GET /v1/resources 2>/dev/null | python3 -c '
import json, sys
try:
    found = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
found = found if isinstance(found, list) else found.get("resources", found.get("items", []))
of = lambda kind, name: next((r.get("status") or {} for r in found if r["kind"] == kind and r["metadata"]["name"] == name), {})
node, phone = of("Node", "n1"), of("RemotePeer", "phone")
print((node.get("people") or {}).get("publicKey") or "-", (phone.get("addresses") or {}).get("ipv4") or "-", node.get("peopleNotes") or "nothing-left-out")
'
            }
            waited=0
            until people | grep -q '^[^-].* 100\.89\.[0-9.]* '; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "n1 has no people's device, or the phone no address: $(people) $(grep -a 'people' "$work/n1.log" | tail -n 5)"
                sleep 1
            done
            sleep 15 # (a pass is made each ten seconds, and says what it could not do)
            people | grep -q ' nothing-left-out$' || fail "the root part did not do all of what was asked for the people: $(people)"
            ! grep -a 'kithd: people: ' "$work/n1.log" || fail "the people's device was not made whole"
            echo "vm.sh: people of two processes: $(people)" >&2
            # The serving part hangs: nobody says who was put out meanwhile, so nobody is let in, and after 5
            # minutes it is killed and another lets the phone in again.
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"strikeagain"},"spec":{"retries":0,"template":{"exec":[
  {"name":"hang","command":["/var/lib/kith/tools/pod","hang","1","1","kithd-serving"]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Job that kills the serving part was not applied"
            waited=0
            until said_in "$work/n1.log" 'kithd: people: nobody is let in: the serving part has said nothing of them'; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "the people were left on the device when their serving part hung: $(grep -a 'people\|serving part' "$work/n1.log" | tail -n 5)"
                sleep 1
            done
            waited=0
            until said_in "$work/n1.log" 'kithd: the serving part has not said for'; do
                waited=$((waited + 1))
                [ "$waited" -lt 420 ] || fail "a serving part that hangs was not ended: $(grep -a 'serving part' "$work/n1.log" | tail -n 5)"
                sleep 1
            done
            waited=0
            until [ "$(said_count "$work/n1.log" 'kithd: people on kwg0' G)" -ge 2 ]; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "the people's device did not come back: $(grep -a 'people' "$work/n1.log" | tail -n 5)"
                sleep 1
            done
            sleep 15
            people | grep -q ' nothing-left-out$' || fail "the phone was not let in again: $(people)"
            api 1 DELETE /v1/resources/Job/default/strikeagain >/dev/null || fail "the Job strikeagain was not deleted"
            # A stop that finds no serving part, which would end what runs: it is ended all the same, and the
            # state's disk let go of. (One that ends again and again is waited for longer each time. The Job strikes in
            # this start of the machine only: in the next it finds its mark and ends.)
            cat >"$work/apply.json" <<EOF
[{"apiVersion":"kith.dev/v1","kind":"Job","metadata":{"name":"strikes"},"spec":{"retries":0,"template":{"exec":[
  {"name":"kill","command":["/var/lib/kith/tools/pod","once","/var/lib/kith/tools/struck","kill","200","1","kithd-serving"]}]}}}]
EOF
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Job that kills each serving part was not applied"
            waited=0
            until said_in "$work/n1.log" 'it is started again in 16 s'; do
                waited=$((waited + 1))
                [ "$waited" -lt 1200 ] || fail "the serving part was not killed five times: $(grep -a 'serving part' "$work/n1.log" | tail -n 5)"
                sleep 0.2
            done
            echo 'sendkey ctrl-alt-delete' | socat - "unix-connect:$work/keys1" >/dev/null || fail "QEMU's monitor of n1 did not answer"
            waited=0
            until said_in "$work/n1.log" 'reboot: Restarting system'; do
                waited=$((waited + 1))
                [ "$waited" -lt 75 ] || fail "a stop that found no serving part did not restart the machine: $(tail -n 5 "$work/n1.log")"
                sleep 0.2
            done
            ! grep -a 'init: unmounting' "$work/n1.log" || fail "what ran held the state's disk at a stop that found no serving part"
            # The mesh's key replaced, with a peer that is two processes too.
            again '--mesh --split' fixed
            join=$(api 1 POST /v1/tokens | field token) || fail "no join token for a second node"
            node 2 "--join 10.9.0.1:7443 --token $join"
            waited=0
            until [ "$(node_says n2 key)" != - ] && [ -n "$(node_says n2 key)" ]; do
                waited=$((waited + 1))
                [ "$waited" -lt 300 ] || fail "n2 did not join the mesh: $(grep -a 'kithd' "$work/n2.log" | tail -n 8)"
                sleep 1
            done
            before=$(node_says n1 key)
            any GET /v1/resources | python3 -c '
import json, sys
found = json.load(sys.stdin)
found = found if isinstance(found, list) else found.get("resources", found.get("items", []))
node = next(r for r in found if r["kind"] == "Node" and r["metadata"]["name"] == "n1")
node["spec"].setdefault("mesh", {})["rotate"] = "guest"
print(json.dumps([{k: node[k] for k in ("apiVersion", "kind", "metadata", "spec")}]))
' >"$work/apply.json"
            any POST /v1/apply "$work/apply.json" >/dev/null || fail "the Node that asks for another key was not applied"
            waited=0
            until [ "$(node_says n1 rotated)" = guest ]; do
                waited=$((waited + 1))
                [ "$waited" -lt 400 ] || fail "n1 did not replace its mesh key: $(grep -a 'kithd: mesh' "$work/n1.log" | tail -n 8)"
                sleep 1
            done
            [ "$(node_says n1 key)" != "$before" ] || fail "n1 says it replaced its mesh key, and has the one from before"
            ! grep -al 'Kernel panic' "$work"/n?.log || fail "a kernel panicked"
            echo "vm.sh: ok: one node with --split: the probe and the live serving part hold uid and gid 4100, no capability in any set, no_new_privs and a filter; the probe its own state directory's mount alone (a root of proc and var), and setuid, a capability, the node's disk, a mount, a namespace or a process made by clone, its tie to the root part taken off, clone3 and TIOCSTI are refused to it; the live one is the first of its own PID namespace; the root part killed under a pod: both started again, the pod the same process; the serving part killed: another started under the same root part, the pod the same process; a link the serving part left where a directory of its own was: moved aside, and never one process with root; a Volume of 2000 files given to another user, and a ConfigMap read there, not written, and changed; kithd's own state, its keys, what holds it and another Volume by its path given to no pod of kith-system, and another directory of the node given; started without the flag and with it again, an exec in the pod found its Volume as it left it; with an address by DHCP it says where it is, and says so again after another lease; started with --people its root part made the device and put a phone on it, let nobody in when the serving part hung, and the phone again once that one was killed; told to stop while no serving part ran, it ended what ran and let go of its disk; with a second node it replaced its mesh key" >&2
            exit 0
