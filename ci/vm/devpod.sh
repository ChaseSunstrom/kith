# shellcheck shell=sh
# shellcheck disable=SC2154 # (names the driver and its parts share)
# Sourced by ci/vm.sh for --test devpod: it runs inside the driver's shell, with its
# variables and functions; not a script to run alone.
            # One node with packages/kith-dev as the guide has it (docs/guide/development.md), its image made
            # of this machine's bash and tmux and of kith built with `remote` (cluster.sh). What it goes on
            # with after its node starts again, what its Identity may and may not do, and a container test
            # started from it in a kith VM Workload.
            mkdir "$work/me"
            cp "$work/ca.pem" "$work/me/ca.crt"
            cp "$work/cert.pem" "$work/me/root.crt"
            (umask 077 && cp "$work/key.pem" "$work/me/root.key")
            as_admin() { timeout 60 "$remote" --server "127.0.0.1:$((port + 1))" --identity "$work/me" "$@"; }
            in_pod() { as_admin exec dev-kith-dev-0 -- "$@"; }
            # WHAT SECONDS COMMAND...: until it holds.
            until_true() {
                what=$1 most=$2 waited=0
                shift 2
                until "$@" >"$work/said" 2>&1; do
                    waited=$((waited + 1))
                    [ "$waited" -lt "$most" ] || fail "waited for $what: $(tail -c 600 "$work/said"); the pod: $(units Workload dev-kith-dev)"
                    sleep 1
                done
            }

            # The Identity, the Role and the RoleBinding are the guide's own, and one more Role for the
            # container test's Job. The owner keeps the plan, and names the first release: no node can take
            # it (nobody signed it), and what is asked here is whether the plan turns to the next.
            awk '/^```yaml$/ { block = ""; within = 1; next } /^```$/ { if (within && block ~ /name: dev-roller/) { printf "%s", block; exit } within = 0 } within { block = block $0 "\n" }' \
                "$root/docs/guide/development.md" >"$work/rights.yaml"
            grep -q 'kind: RoleBinding' "$work/rights.yaml" || fail "the guide has no block with the Identity dev-roller and its RoleBinding"
            cat >>"$work/rights.yaml" <<'EOF'
---
apiVersion: kith.dev/v1
kind: Role
metadata: { name: tests-in-a-vm }
spec: { rules: [{ kinds: [Job], verbs: [get, apply], namespaces: [default], names: [container-test] }] }
---
apiVersion: kith.dev/v1
kind: RoleBinding
metadata: { name: tests-in-a-vm }
spec: { role: tests-in-a-vm, subjects: [dev-roller] }
EOF
            as_admin apply -f "$work/rights.yaml" >&2 || fail "the guide's rights were not applied"
            unsigned() { # NAME VERSION
                printf 'apiVersion: kith.dev/v1\nkind: OSRelease\nmetadata: { name: %s }\nspec: { version: %s, image: "http://10.0.2.100/%s.update" }\n' "$1" "$2" "$1"
            }
            plan() { printf 'apiVersion: kith.dev/v1\nkind: UpdatePlan\nmetadata: { name: all }\nspec: { release: %s }\n' "$1"; }
            { unsigned dev 9.0.0-one; echo ---; plan dev; } >"$work/owner.yaml"
            as_admin apply -f "$work/owner.yaml" >&2 || fail "the owner's release and plan were not applied"

            # The package, as the guide renders it. What it goes on with says which start of the machine it is
            # (the kernel's boot id), on the Volume, and stays.
            # shellcheck disable=SC2016 # (the pod's shell expands it, not this one)
            goes_on='cat /proc/sys/kernel/random/boot_id >>"$HOME/starts";
                if [ -f "$HOME/message" ]; then echo "restored-$(cat "$HOME/message")"; fi;
                echo session-ready;
                while read -r text; do echo "$text" >"$HOME/message"; echo "accepted-$text"; done'
            "$root/target/debug/kith" package render "$root/packages/kith-dev" --name dev --set node=n1 --set image=kith.test/dev:1 \
                --set 'deviceClaims=[]' --set 'reserve={cpu: "1", memory: 256Mi, storage: 64Mi}' --set identity=dev-roller \
                --set "resume='$goes_on'" >"$work/dev.yaml" || fail "the package kith-dev was not rendered"
            as_admin apply -f "$work/dev.yaml" >&2 || fail "what kith-dev renders was not applied"
            until_true "a shell in the pod" 180 in_pod sh -c :
            resumed() { # HOW-MANY starts are on the Volume, each of another start of the machine, and the session is there
                in_pod tmux has-session -t resume && in_pod cat /work/starts >"$work/starts" \
                    && [ "$(wc -l <"$work/starts")" = "$1" ] && [ "$(sort -u "$work/starts" | wc -l)" = "$1" ]
            }
            until_true "the session that resumes" 60 resumed 1
            attach() {
                python3 "$root/ci/vm/devpod-terminal.py" "$1" "$remote" --server "127.0.0.1:$((port + 1))" \
                    --identity "$work/me" exec dev-kith-dev-0 -- tmux attach -t resume || fail "tmux attach on start $1"
            }
            attach 1
            in_pod sh -c 'echo kept >/work/checkout' || fail "the pod's user cannot write its Volume"
            echo "vm.sh: the pod of kith-dev is up, with its tmux session" >&2

            # As its Identity, from the pod: one release and no other, not the plan, nothing else.
            # shellcheck disable=SC2016 # (the pod's shell expands it, not this one)
            as_dev() { in_pod sh -c 'exec kith --server "$(cat /run/kith/identity/address)" "$@"' sh "$@"; }
            until_true "the pod's Identity to be let in" 90 as_dev get osrelease/dev
            sends() { as_admin exec dev-kith-dev-0 -- sh -c "cat >/tmp/$1" || fail "the file $1 did not reach the pod"; }
            unsigned dev 9.0.0-two | sends release.yaml
            as_dev apply -f /tmp/release.yaml >"$work/said" 2>&1 || fail "the pod may not roll its release: $(cat "$work/said")"
            turned() {
                any GET /v1/resources | python3 -c '
import json, sys
found = json.load(sys.stdin)
found = found if isinstance(found, list) else found.get("resources", found.get("items", []))
status = next((r.get("status") or {}) for r in found if r["kind"] == "UpdatePlan")
print(json.dumps(status))
sys.exit(status.get("release") != "9.0.0-two")
'
            }
            until_true "the owner's plan to turn to the pod's release" 60 turned
            refused() { # WHAT, and what the pod runs
                what=$1
                shift
                ! as_dev "$@" >"$work/said" 2>&1 || fail "the pod's Identity was let $what"
                grep -q 'may not' "$work/said" || fail "the pod's Identity was not let $what, but not for its rights: $(cat "$work/said")"
            }
            plan other | sends plan.yaml
            refused "aim the plan elsewhere" apply -f /tmp/plan.yaml
            unsigned other 9.0.0-two | sends other.yaml
            refused "write another release" apply -f /tmp/other.yaml
            refused "delete its release" delete osrelease/dev
            refused "read the node" get node/n1
            echo "vm.sh: the pod rolled its one release, and was refused the plan, another release and the rest" >&2

            # The container test: a machine of its own, with its own kernel and kithd, started from the pod.
            cat <<'EOF' | sends container-test.yaml
apiVersion: kith.dev/v1
kind: Job
metadata: { name: container-test }
spec:
  retries: 0
  timeoutSeconds: 240
  template:
    restartPolicy: never
    vms:
      - name: machine
        kernel: /var/lib/kith/tools/guest
        initrd: /var/lib/kith/tools/guest.initrd
        memory: 512Mi
        cpus: 1
        cmdline: console=ttyS0 loglevel=4 panic=-1
EOF
            as_dev apply -f /tmp/container-test.yaml >"$work/said" 2>&1 || fail "the pod may not start its container test: $(cat "$work/said")"
            waited=0
            until line=$(units Job container-test) && case $line in *' succeeded'* | *' failed'*) true ;; *) false ;; esac; do
                waited=$((waited + 1))
                [ "$waited" -lt 260 ] || fail "the container test did not finish: $line"
                sleep 1
            done
            as_dev logs job/container-test >"$work/container-test.log" 2>&1 || fail "the pod cannot read its container test: $(tail -c 600 "$work/container-test.log")"
            # (`pod self` says which process it is: 1, of a container. The machine's own first is its script.)
            grep -aq 'container-test: nested: pid 1, uid ' "$work/container-test.log" || fail "no container ran in the VM ($line): $(tail -c 1500 "$work/container-test.log")"
            echo "vm.sh: a container ran under a kithd of its own in a VM the pod started, and the pod read its output" >&2

            # The node starts again: the same pod, the Volume's files, and the session anew.
            boots=$(starts 1 a)
            echo 'sendkey ctrl-alt-delete' | socat - "unix-connect:$work/keys1" >/dev/null || fail "QEMU's monitor did not answer"
            again() { [ "$(starts 1 a)" -gt "$boots" ]; }
            until_true "the node to start again" 120 again
            until_true "the session after the restart" 240 resumed 2
            attach 2
            echo "vm.sh: the desktop terminal exchanged messages on both starts and the first message came back" >&2
            [ "$(in_pod cat /work/checkout)" = kept ] || fail "the Volume lost what the pod wrote before the restart"
            until_true "the pod's Identity after the restart" 90 as_dev get osrelease/dev
            ! grep -al 'Kernel panic' "$work"/n?.log || fail "a kernel panicked"
            echo "vm.sh: ok: kith-dev: after its node started again the pod went on in its tmux session with the Volume's files; its Identity rolled the one release its Role names and was refused the plan, another release, a delete and a Node; a container test it started ran in a VM of its own under its own kithd"
            exit 0
