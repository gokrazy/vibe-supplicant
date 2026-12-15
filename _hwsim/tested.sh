#!/bin/sh
# Runs what the commit checked out must pass,
# and prints the Tested: line of its message:
#
#   - make, if there is a Makefile;
#   - the scenarios of matrix.sh that vibesup runs here
#     and did not run in the parent commit (VIBESUP_ROWS),
#     or with FULL=1 all of them;
#   - with REFERENCE=1, every scenario with the other stations;
#   - every mode of nm.sh, if the commit changes internal/wpasdbus or nm.sh;
#   - each fuzz target that the parent commit did not have, for FUZZTIME,
#     or with FUZZ=all every fuzz target.
#
# With FULL=1 in a tree with parity.sh, parity.sh runs in place of
# matrix.sh and nm.sh: it is vibesup's column and every mode of nm.sh.
#
# The logs go to $TESTED_DIR/<tree> (default /tmp/vibe-tested),
# keyed by the tree: a result holds for every commit with that tree.
#
#   FUZZTIME=       how long each fuzz target runs (default 1m)
#   RADIUS_DIR=     see run.sh; passed on where a scenario needs it
#
# Exit status: 0 if everything passed; the Tested: line is then in
# $TESTED_DIR/<tree>/tested.
set -u

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/.." && pwd)
cd "$top"
tree=$(git rev-parse HEAD^{tree})
git diff --quiet HEAD || tree=$tree-dirty
out=${TESTED_DIR:-/tmp/vibe-tested}/$tree
rm -rf "$out"
mkdir -p "$out"
fuzztime=${FUZZTIME:-1m}
failed=0
tested=

step() {
	name=$1
	what=$2
	shift 2
	echo "tested: $what ($out/$name.log)" >&2
	if "$@" > "$out/$name.log" 2>&1; then
		tested="$tested
$what"
	else
		echo "tested: FAIL: $what" >&2
		failed=1
	fi
}

rows() {
	sed -n 's/^VIBESUP_ROWS="\(.*\)"$/\1/p'
}

count() {
	n=$(echo $1 | wc -w)
	[ "$n" = 1 ] && echo "1 scenario" || echo "$n scenarios"
}

[ -f Makefile ] && step make make make

parity=0
[ "${FULL:-0}" = 1 ] && [ -x _hwsim/parity.sh ] && parity=1
if [ $parity = 1 ]; then
	step parity "_hwsim/parity.sh" _hwsim/parity.sh
elif grep -q '^VIBESUP_ROWS=' _hwsim/matrix.sh; then
	now=$(rows < _hwsim/matrix.sh)
	if [ "${FULL:-0}" = 1 ]; then
		new=$now
		what="vibesup's column of _hwsim/matrix.sh ($(count "$now"))"
	else
		before=$(git show HEAD^:_hwsim/matrix.sh 2> /dev/null | rows)
		new=
		for r in $now; do
			case " $before " in *" $r "*) ;; *) new="$new $r" ;; esac
		done
		what="_hwsim/matrix.sh with vibesup in$new"
	fi
	[ -n "$new" ] && step matrix "$what" env STATIONS=vibesup _hwsim/matrix.sh $new
fi
if [ "${REFERENCE:-0}" = 1 ]; then
	step reference "_hwsim/matrix.sh with wpa_supplicant and the firmware-like station" \
		env STATIONS="firmware-like wpa_supplicant" _hwsim/matrix.sh
fi

if [ $parity = 0 ] && [ -x _hwsim/nm.sh ] &&
	! git diff --quiet HEAD^ HEAD -- internal/wpasdbus _hwsim/nm.sh; then
	# The modes are those that nm.sh accepts (its first case "$MODE").
	modes=$(sed -n '/^case "\$MODE" in/,/^\*)/{p;/^\*)/q}' _hwsim/nm.sh |
		sed -n 's/^\([a-z0-9 |-]*\)) ;;$/\1/p' | tr -d '|')
	grep -q '^SWAP=' _hwsim/nm.sh && modes="$modes swap"
	for m in $modes; do
		if [ "$m" = swap ]; then
			step "nm-$m" "_hwsim/nm.sh $m" env MODE=wpa2 SWAP=1 _hwsim/nm.sh
		else
			step "nm-$m" "_hwsim/nm.sh $m" env MODE="$m" _hwsim/nm.sh
		fi
	done
fi

# fuzz targets as <package directory>:<name>
targets() {
	git grep -E '^func Fuzz[A-Za-z0-9_]*\(' "$1" -- '*_test.go' |
		sed 's/^[^:]*://; s,/[^/:]*_test\.go:func \(Fuzz[A-Za-z0-9_]*\)(.*,:\1,'
}
before=$(targets HEAD^ 2> /dev/null)
for t in $(targets HEAD); do
	if [ "${FUZZ:-new}" != all ]; then
		echo "$before" | grep -qx "$t" && continue
	fi
	dir=${t%%:*}
	name=${t#*:}
	# Targets of different packages can have the same name.
	step "fuzz-${dir##*/}-$name" "$name ($dir) for $fuzztime" \
		systemd-run --user --scope -q -p MemoryMax=4G \
		go test -run='^$' -fuzz="^$name\$" -fuzztime="$fuzztime" "./$dir"
done

if [ $failed != 0 ]; then
	echo "tested: FAIL, see $out" >&2
	exit 1
fi
echo "$tested" | sed '1d' | awk '
	{ line[NR] = $0 }
	END {
		for (i = 1; i <= NR; i++) {
			s = (i == 1 ? "Tested: " : "") line[i] (i < NR ? ";" : ".")
			print s
		}
	}' | fold -s -w 72 | sed 's/ $//' > "$out/tested"
cat "$out/tested"
