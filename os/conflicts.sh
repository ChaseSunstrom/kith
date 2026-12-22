#!/bin/sh
# Refuses a set of features that do not go together, as their feature files' `# conflicts:`
# lines say: `sh os/conflicts.sh ROOT FEATURE...`, run by os/build.sh for a --spec. ROOT is the
# repository (its os/features holds the feature files). Exit 0 when the set is fine; 1 with the
# reason otherwise.
#
# A `# conflicts:` line is read as build.rs reads it: a line that loosely says so (any spacing,
# any case) must be written exactly `# conflicts:`, or the set is refused, since a misspelt one
# would be a pair left out in silence. A pair named by either feature is refused.
set -eu
root=$1
shift
chosen=" $* "
for f in "$@"; do
    file=$root/os/features/$f.config
    # (The spaces and tabs go, not the newlines: each line is read on its own.)
    loose=$(tr -d ' \t\r\v\f' <"$file" | grep -ci '^#conflicts:') || true
    exact=$(grep -c '^# conflicts:' "$file") || true
    if [ "$loose" != "$exact" ]; then
        echo "build.sh: --spec: $file has a '# conflicts:' line written otherwise" >&2
        exit 1
    fi
    for other in $(sed -n 's/^# conflicts:[[:space:]]*//p' "$file"); do
        case $chosen in
        *" $other "*)
            echo "build.sh: --spec: '$f' and '$other' do not go together ($file says why)" >&2
            exit 1
            ;;
        esac
    done
done
