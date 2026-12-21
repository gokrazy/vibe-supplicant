#!/bin/sh
# Does this checkout still do everything the supplicant did?
# Runs what a change must keep passing on simulated radios:
# the vibesup column of matrix.sh (all scenarios, or those named),
# and, with no scenarios named, those of nm.sh
# (NetworkManager with vibesup behind it).
#
# The output also goes to /tmp/vibe-parity/<commit>[-dirty].<random>/log,
# next to the changes it ran with (git diff):
# a directory for each run, so that no run reads the result of another.
#
# Usage: parity.sh [scenario of matrix.sh...]
#
#   RADIUS_DIR=     see run.sh; all scenarios need it
#   NO_RADIUS=1     run all scenarios but those with the RADIUS server;
#                   the result then says so
#
# Exit status: 0 = everything is as expected, 2 = RADIUS_DIR is missing.
set -u

here=$(cd "$(dirname "$0")" && pwd)
rev=$(git -C "$here" rev-parse --short=12 HEAD)
git -C "$here" diff --quiet HEAD || rev=$rev-dirty
if [ $# = 0 ] && [ -z "${RADIUS_DIR:-}" ] && [ "${NO_RADIUS:-0}" != 1 ]; then
	echo "parity: RADIUS_DIR is not set (see run.sh); NO_RADIUS=1 runs without the RADIUS scenarios" >&2
	exit 2
fi
mkdir -p /tmp/vibe-parity
out=$(mktemp -d "/tmp/vibe-parity/$rev.XXXXXX") || exit 2
git -C "$here" diff HEAD > "$out/diff"
{
	failed=0
	echo "parity: $(git -C "$here" rev-parse --abbrev-ref HEAD) $rev, $(date -Is)"
	STATIONS=vibesup "$here/matrix.sh" "$@" || failed=1
	if [ $# = 0 ]; then
		for mode in offer list wpa2 wpa2-wrong sae open peap peap-system-ca pmf pmf-unprotected swap sleep sleep-capture; do
			case "$mode" in
			peap-system-ca) MODE=peap EAP_CA=system "$here/nm.sh" > "$out/nm-$mode.log" 2>&1 ;;
			swap) MODE=wpa2 SWAP=1 "$here/nm.sh" > "$out/nm-$mode.log" 2>&1 ;;
			# What a laptop's resume does, with only vibesup randomizing scans.
			sleep-capture) MODE=sleep SCAN_RAND=no CAPTURE=1 "$here/nm.sh" > "$out/nm-$mode.log" 2>&1 ;;
			*) MODE=$mode "$here/nm.sh" > "$out/nm-$mode.log" 2>&1 ;;
			esac
			status=$?
			echo "nm / $mode: exit status $status ($out/nm-$mode.log)"
			[ $status = 0 ] || failed=1
		done
	fi
	if [ $failed != 0 ]; then
		echo "parity: FAIL"
	elif [ $# = 0 ] && [ -z "${RADIUS_DIR:-}" ]; then
		echo "parity: PASS without the RADIUS scenarios (NO_RADIUS=1)"
	else
		echo "parity: PASS"
	fi
	echo "parity: done $(date -Is)"
} 2>&1 | tee "$out/log"
# The whole line: the first one names the branch, which may start with PASS.
grep -qE '^parity: PASS( without the RADIUS scenarios \(NO_RADIUS=1\))?$' "$out/log"
