# shellcheck shell=sh
# Sourced by the scripts that use mac80211_hwsim:
# only one of them runs at a time on a machine, also across checkouts.
# Waits for the lock, then removes what a killed run left behind
# (we hold the lock, so nobody else is using it).
#
# The run gets its own session (setsid),
# so that killing the caller's process group (a timeout)
# does not take the run away before its cleanup.
if [ "${HWSIM_LOCK:-}" != held ]; then
	export HWSIM_LOCK=held
	exec setsid -w flock /tmp/vibe-hwsim.lock "$0" "$@"
fi
for ns in vibesup nm-sta nm-ap; do
	if sudo ip netns list | grep -q "^$ns\b"; then
		echo "hwsim: removing the network namespace $ns, which a killed run left behind" >&2
		sudo ip netns pids "$ns" | xargs -r sudo kill
		sudo ip netns del "$ns"
	fi
done
if [ -d /sys/module/mac80211_hwsim ]; then
	echo "hwsim: unloading mac80211_hwsim, which a killed run left behind" >&2
	# Only the hostapd of a run: its configuration is in a run's log directory
	# (see LOGS in run.sh). Any other hostapd on this machine is not ours.
	# Also tmp.*, the log directory of older checkouts,
	# whose runs take the same lock.
	sudo pkill -f 'hostapd .*/(vibe-hwsim|tmp)\.[^/]*/hostapd\.conf' || true
	sudo ip link del brhwsim 2> /dev/null || true
	sleep 1
	sudo rmmod mac80211_hwsim
fi
