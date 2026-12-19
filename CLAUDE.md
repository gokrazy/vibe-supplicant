# vibe-supplicant

## Commits

Read a few nearby commits (`git log -5 --format=%B -- <path>`) before writing
one, and match them:

- One logical change per commit. Each commit passes `make` on its own:
  check with `git checkout <commit> && make` for every commit of a series.
  To split finished work, save the final files, strip the later commits'
  parts to get each earlier state, commit in order, and check that the
  last commit's tree equals the saved one.
- Subject: `<package path>[, <package path>]: <what changed>`,
  lowercase, no period, e.g.
  `internal/supplicant: scan the channel of the last connection first`.
- The body opens with `Before this commit, …`: the problem, with what it
  cost. Then what we do now (`We now …`, or `findAP now …`), why, and what
  it costs (`The price: …`). Name the attacker's view where it matters
  (`whoever forges …`).
- Semantic line breaks (sembr): one clause per line, broken at
  punctuation or clause boundaries, never only to fill the line.
- Numbers are measured, with a space before the unit
  (`3 to 5 s`, `0.12 s`, `-66 dBm`), and say what they were measured on.
- End with what actually ran, nothing else:
  `Tested: make.` or
  `Tested: make;` + the hwsim command on the next line,
  with its results as a block indented by 4 spaces.
- Then the `Co-Authored-By:` trailer.

## AlexNot-simple

Simple as in https://ncase.me/alexnot-paper (section 3.4): not shortest,
but general and condensed: easy to ask questions of.

- Fewer free parameters. Before adding a constant, derive it from what the
  code already has: e.g. `scanTimeout` bounds how old scan results may be,
  `roamThreshold + roamHysteresis` is a signal we would not roam away from,
  and `Scanner.Scan` / `scanFor` return how old their own results may be
  (no extra slack on top). Prefer one limit over several.
  If a new constant is unavoidable, its comment says why that value,
  with the measurement behind it.
- Prefer invariants over heuristics: the kernel ages scan results by the time
  spent suspended (`cfg80211_bss_age`); an AP is on one channel at a time
  (keep the entry per BSSID seen last).
- Small counts are cheaper to understand than large ones (0, 1, then 2 to 4).
- The same rules apply to commit messages: keep only what helps a reader
  answer questions about the change. Drop arguments that no longer apply.

## Code style

Follow the surrounding code: doc comments in full sentences that explain why,
the `// config` / `// state` struct groups, log messages that say what
happens next (`…; scanning all channels`).
Keep README.md and docs/architecture.md in step with behaviour changes.

## Testing

- `make`: vet, tests with `-race`, staticcheck, install.
- `_hwsim/`: mac80211_hwsim scenarios. They need sudo, load and unload
  mac80211_hwsim, and must run as `./nm.sh`, `./matrix.sh`, `./parity.sh`
  (not `sh nm.sh`: lock.sh re-executes `$0`).
  `MODE=sleep ./nm.sh` measures reconnects after NetworkManager's
  sleep/wake (the suspend path).
  `NO_RADIUS=1 ./parity.sh` runs everything (about 30 minutes).
- When a hwsim scenario fails, run it with the old code too
  (`git stash push -- internal/`) before blaming the change:
  some scenarios (roam, eap-roam) can fail on the machine's state alone.

## On the laptop

`vibesup-nm.service` runs vibesup behind NetworkManager.
NetworkManager logs at WARN only: the moment it has an IP configuration
is systemd-resolved's `Bus client set DNS server list` line.
Correlate with suspend via `PM: suspend exit` in the kernel log.
