# shellcheck shell=sh
# shellcheck disable=SC2034,SC2154 # (names the driver and its parts share)
# Sourced by ci/vm/cluster.sh for --test clockleader: it runs inside the driver's shell, with its
# variables and functions; not a script to run alone.
#
# A leader does not move the others' set clocks by hours (T-1228, T-1838), and two voters that agree
# step the third. No node reaches a time server (their cards out are restricted: nothing answers
# SNTP), so no clock is vouched for. All three lose power; n1 starts again with its RTC eight hours
# ahead (QEMU -rtc base=, and no-kvmclock so that its kernel reads it), campaigns alone, and the other
# two start together after it. Neither follows it, whether it checked before the other answered or
# after; and n1, whoever leads, hears two of three voters agree eight hours from it, and steps to them.
            # (Once all three vote: the majority counted is of the voters.)
            waited=0
            until [ "$(logs_said G 'cluster members: ReplaceAllVoters({[0-9]*, [0-9]*, [0-9]*})' "$work"/n?.log)" -gt 0 ]; do
                waited=$((waited + 1))
                [ "$waited" -lt 120 ] || fail "the three nodes did not all become voters: $(grep -ah 'cluster members' "$work"/n?.log | tail -n 3)"
                sleep 1
            done
            # A node's clock less this machine's, in seconds, by the Date of its answer (hyper's,
            # read from the guest's clock; whole seconds). Any answer has one: a refusal too.
            skew() { # N
                date=$(curl -sk -o /dev/null -D - --max-time 5 "https://127.0.0.1:$((port + $1))/v1/clock" | tr -d '\r' | sed -n 's/^[Dd]ate: //p')
                [ -n "$date" ] || return 1
                echo $(($(date -u -d "$date" +%s) - $(date +%s)))
            }
            near() { [ "$1" -ge -5 ] && [ "$1" -le 5 ]; } # SECONDS: within 5 s of this machine's
            # All three from power lost.
            started() {
                for pid in $vms; do kill "$pid" 2>/dev/null || true; done
                for pid in $vms; do wait "$pid" 2>/dev/null || true; done
                dumps="-rtc base=$(date -u -d '8 hours' +%Y-%m-%dT%H:%M:%S)" gateway=' no-kvmclock'
                node 1
                dumps='' gateway=''
                waited=0
                until ahead=$(skew 1) && [ "$ahead" -gt 28000 ]; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 180 ] || fail "n1 did not start eight hours ahead: it says ${ahead:-nothing} s ($(tail -n 3 "$work/n1.log"))"
                    sleep 1
                done
                echo "vm.sh: n1 started $ahead s ahead, alone" >&2
                # (A while alone: its term passes theirs, and it asks them first when they are up.)
                sleep 10
                node 2
                node 3
                waited=0
                until said_in "$work/n1.log" "to the time of the cluster's voters"; do
                    waited=$((waited + 1))
                    [ "$waited" -lt 300 ] || fail "n1 was not stepped to the voters' time: $(grep -ah 'kithd: clock' "$work"/n?.log | tail -n 6)"
                    kept
                    sleep 1
                done
            }
            kept() { # n2 and n3 are near this machine's time, where they answer
                for n in 2 3; do
                    if said=$(skew "$n") && ! near "$said"; then
                        fail "n$n was moved to $said s from this machine's time: $(grep -a 'kithd: clock' "$work/n$n.log" | tail -n 3)"
                    fi
                done
            }
            started
            # And they keep it, past the next check (a minute: their first found no leader).
            sleep 70
            for n in 1 2 3; do
                said=$(skew "$n") || fail "n$n did not answer"
                near "$said" || fail "n$n is $said s from this machine's time: $(grep -a 'kithd: clock' "$work/n$n.log" | tail -n 3)"
            done
            said=$(console_lines "$work/n2.log" | grep -ah "the cluster's leader says the clock is" | tail -n 1)
            echo "vm.sh: ok: three nodes with no time server; all lost power, n1 started again $ahead s ahead; n2 and n3 kept this machine's time within 5 s, and stepped n1 back to it${said:+; n2 said: ${said#*kithd: }}" >&2
            exit 0
