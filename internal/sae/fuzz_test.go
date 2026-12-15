package sae

import "testing"

// FuzzHandle checks that authentication frames from anyone
// do not make the exchange panic, and that they do not authenticate us:
// neither on their own, nor after the AP's genuine commit,
// since that takes a confirm made with the password;
// nor two in a row.
// With SAE-EXT-KEY and for the firmware, too.
func FuzzHandle(f *testing.F) {
	const (
		afterCommit = 1 << iota // the AP's genuine commit came first
		external                // Config.External
		extKey                  // SAE-EXT-KEY (with hash to element only)
	)
	selector := []byte{elemExtension, 5, extAKMSuite, 0x00, 0x0f, 0xac, 24}
	garbage := make([]byte, sendConfirmLen+32)
	ap, sta := newPair(f, testPassword, false)
	f.Add(byte(0), ap.receiveCommit(sta.Commit()), []byte{})
	f.Add(byte(0), ap.frame(txCommit, statusTokenRequired, []byte{group, 0, 1, 2, 3}), ap.receiveCommit(sta.Commit()))
	f.Add(byte(afterCommit), ap.frame(txConfirm, statusSuccess, garbage), []byte{})
	f.Add(byte(afterCommit|external), ap.frame(txConfirm, statusChallengeFailure, nil), ap.frame(txConfirm, statusSuccess, garbage))
	// With hash to element, the commit has another status code,
	// and a token comes in a container element.
	h2eAP, h2eSTA := newPair(f, testPassword, true)
	f.Add(byte(0), h2eAP.receiveCommit(h2eSTA.Commit()), []byte{})
	f.Add(byte(0), h2eAP.frame(txCommit, statusTokenRequired, []byte{group, 0, elemExtension, 4, extTokenContainer, 1, 2, 3}), []byte{})
	h2eAP.akm = selector
	f.Add(byte(extKey|external), h2eAP.receiveCommit(h2eSTA.Commit()), h2eAP.frame(txConfirm, statusSuccess, garbage))
	f.Fuzz(func(t *testing.T, flags byte, frame, frame2 []byte) {
		for _, h2e := range []bool{false, true} {
			// An AP that knows another password:
			// its commit is genuine, but no confirm it could make verifies.
			ap, sta := newPair(t, "another password", h2e)
			sta.external = flags&external != 0
			if flags&extKey != 0 && h2e {
				ap.akm, sta.akm = selector, 0x000fac18
			}
			if flags&afterCommit != 0 {
				if _, _, err := sta.Handle(ap.receiveCommit(sta.Commit())); err != nil {
					t.Fatal(err)
				}
			}
			// Two frames: the second sees the state the first left.
			for _, fr := range [][]byte{frame, frame2} {
				if _, done, _ := sta.Handle(fr); done {
					t.Fatal("authenticated by a frame without the password")
				}
			}
		}
	})
}
