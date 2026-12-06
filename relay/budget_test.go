package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// withBudget swaps in a test budget and restores the real one afterwards.
func withBudget(t *testing.T, b *budget) {
	t.Helper()
	if b.now == nil {
		b.now = time.Now
	}
	if b.month == "" {
		b.month = b.currentMonth()
	}
	old := egress
	egress = b
	t.Cleanup(func() { egress = old })
}

func chunk(n int) []byte { return encodeBatch([][]byte{bytes.Repeat([]byte{1}, n)}) }

func TestMonthlyCapRefusesRelayedDataButNotHandshakes(t *testing.T) {
	withBudget(t, &budget{monthlyMax: 1000})
	egress.addSent(1000) // budget used up

	tok, ip := uniq("m"), uniqIP()
	path := "/relay/" + tok + "/s2r/send"
	// A handshake-sized message still goes through...
	if r := do(t, "POST", path, ip, chunk(4000)); r.Code != 200 {
		t.Fatalf("handshake refused: %d %s", r.Code, r.Body)
	}
	// ...but pushing past the handshake allowance is refused.
	for i := 0; i < 8; i++ {
		r := do(t, "POST", path, ip, chunk(60000))
		if r.Code == 403 {
			return
		}
		do(t, "GET", "/relay/"+tok+"/s2r/recv?rid=0123456789abcdef", ip, nil) // drain
	}
	t.Fatal("relayed data was never refused after the monthly cap")
}

func TestSessionCap(t *testing.T) {
	withBudget(t, &budget{sessionMax: handshakeAllowance + 100000})
	tok, ip := uniq("s"), uniqIP()
	path := "/relay/" + tok + "/s2r/send"
	refused := false
	for i := 0; i < 10 && !refused; i++ {
		r := do(t, "POST", path, ip, chunk(60000))
		refused = r.Code == 403
		do(t, "GET", "/relay/"+tok+"/s2r/recv?rid=0123456789abcdef", ip, nil)
	}
	if !refused {
		t.Fatal("session cap never applied")
	}
	// Another session is unaffected.
	if r := do(t, "POST", "/relay/"+uniq("s")+"/s2r/send", uniqIP(), chunk(60000)); r.Code != 200 {
		t.Fatalf("fresh session refused: %d", r.Code)
	}
}

func TestRecvCountsEgress(t *testing.T) {
	withBudget(t, &budget{})
	tok, ip := uniq("e"), uniqIP()
	do(t, "POST", "/relay/"+tok+"/s2r/send", ip, chunk(5000))
	do(t, "GET", "/relay/"+tok+"/s2r/recv?rid=0123456789abcdef", ip, nil)
	if _, sent := egress.snapshot(); sent < 5000 {
		t.Fatalf("egress counted %d bytes, want >= 5000", sent)
	}
}

func TestMonthRolloverResetsCount(t *testing.T) {
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	b := &budget{monthlyMax: 100, now: func() time.Time { return now }}
	b.month = b.currentMonth()
	b.addSent(500)
	if b.allowPush("1.2.3.4", handshakeAllowance, 1) {
		t.Fatal("should be over the cap")
	}
	now = now.Add(2 * time.Hour) // January
	if !b.allowPush("1.2.3.4", handshakeAllowance, 1) {
		t.Fatal("cap should reset in a new month")
	}
}

func TestUsageFileSurvivesRestart(t *testing.T) {
	f := filepath.Join(t.TempDir(), "sub", "usage.json")
	b := &budget{file: f, now: time.Now}
	b.month = b.currentMonth()
	b.addSent(12345)
	b.save()

	b2 := &budget{file: f, now: time.Now}
	b2.month = b2.currentMonth()
	b2.load()
	if _, sent := b2.snapshot(); sent != 12345 {
		t.Fatalf("reloaded %d, want 12345", sent)
	}
	if _, err := os.Stat(f + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
}

func TestPerIPCap(t *testing.T) {
	withBudget(t, &budget{ipMax: 300000})
	ip := uniqIP()
	refused := false
	// Several transfers from one IP: the IP cap applies across sessions.
	for i := 0; i < 20 && !refused; i++ {
		tok := uniq("i")
		for j := 0; j < 8 && !refused; j++ {
			r := do(t, "POST", "/relay/"+tok+"/s2r/send", ip, chunk(60000))
			refused = r.Code == 403
			do(t, "GET", "/relay/"+tok+"/s2r/recv?rid=0123456789abcdef", ip, nil)
		}
	}
	if !refused {
		t.Fatal("per-IP cap never applied")
	}
	// The capped IP can still do handshakes...
	if r := do(t, "POST", "/relay/"+uniq("i")+"/s2r/send", ip, chunk(4000)); r.Code != 200 {
		t.Fatalf("handshake refused for capped IP: %d", r.Code)
	}
	// ...and other IPs are unaffected.
	other := uniqIP()
	tok := uniq("i")
	for j := 0; j < 6; j++ {
		if r := do(t, "POST", "/relay/"+tok+"/s2r/send", other, chunk(60000)); r.Code != 200 {
			t.Fatalf("other IP refused: %d", r.Code)
		}
		do(t, "GET", "/relay/"+tok+"/s2r/recv?rid=0123456789abcdef", other, nil)
	}
}

func TestHandshakeBytesDontCountAgainstIP(t *testing.T) {
	b := &budget{ipMax: 1000, now: time.Now}
	b.month = b.currentMonth()
	for i := 0; i < 100; i++ {
		b.recordPush("9.9.9.9", 0, 4000) // 100 handshakes
	}
	if b.perIP["9.9.9.9"] != 0 {
		t.Fatalf("handshakes charged %d bytes", b.perIP["9.9.9.9"])
	}
	b.recordPush("9.9.9.9", handshakeAllowance-100, 600)
	if b.perIP["9.9.9.9"] != 500 {
		t.Fatalf("charged %d, want 500", b.perIP["9.9.9.9"])
	}
}

func TestCapIsReportedToTheOtherSide(t *testing.T) {
	withBudget(t, &budget{sessionMax: handshakeAllowance + 1000})
	tok, ip := uniq("o"), uniqIP()
	do(t, "POST", "/relay/"+tok+"/s2r/send", ip, chunk(60000))
	// The sender's next batch goes over the cap.
	for i := 0; i < 8; i++ {
		if r := do(t, "POST", "/relay/"+tok+"/s2r/send", ip, chunk(60000)); r.Code == 403 {
			break
		}
	}
	// The receiver still gets what was queued, then 403.
	rid := "?rid=0123456789abcdef"
	if r := do(t, "GET", "/relay/"+tok+"/s2r/recv"+rid, ip, nil); r.Code != 200 {
		t.Fatalf("queued data not delivered: %d", r.Code)
	}
	if r := do(t, "GET", "/relay/"+tok+"/s2r/recv"+rid, ip, nil); r.Code != 403 {
		t.Fatalf("receiver poll after cap: %d, want 403", r.Code)
	}
	// So does the sender's own poll for the receiver's replies.
	if r := do(t, "GET", "/relay/"+tok+"/r2s/recv?rid=fedcba9876543210", ip, nil); r.Code != 403 {
		t.Fatalf("sender poll after cap: %d, want 403", r.Code)
	}
}
