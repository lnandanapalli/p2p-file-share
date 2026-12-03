package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// Every test uses its own tokens and client IPs: the relay keeps sessions
// and rate-limit buckets in package-level state.
var seq atomic.Int64

func uniq(prefix string) string {
	return fmt.Sprintf("%s%031d", prefix, seq.Add(1))[:32]
}

func uniqIP() string {
	n := seq.Add(1)
	return fmt.Sprintf("10.%d.%d.%d", (n>>16)&255, (n>>8)&255, n&255)
}

func do(t *testing.T, method, path, ip string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("X-Client-IP", ip)
	rec := httptest.NewRecorder()
	relayHandler(rec, req)
	return rec
}

func TestSendThenReceive(t *testing.T) {
	tok, ip := uniq("t"), uniqIP()
	pkts := [][]byte{[]byte("hello"), {}, bytes.Repeat([]byte{7}, 40000)}
	if r := do(t, "POST", "/relay/"+tok+"/s2r/send", ip, encodeBatch(pkts)); r.Code != 200 {
		t.Fatalf("send: %d %s", r.Code, r.Body)
	}
	r := do(t, "GET", "/relay/"+tok+"/s2r/recv?rid=0123456789abcdef", ip, nil)
	if r.Code != 200 {
		t.Fatalf("recv: %d %s", r.Code, r.Body)
	}
	got, err := decodeBatch(r.Body.Bytes())
	if err != nil || len(got) != len(pkts) {
		t.Fatalf("got %d packets, err %v", len(got), err)
	}
	for i := range pkts {
		if !bytes.Equal(got[i], pkts[i]) {
			t.Fatalf("packet %d differs", i)
		}
	}
}

func TestOnlyTheFirstReaderMayDrainAMailbox(t *testing.T) {
	tok, ip := uniq("c"), uniqIP()
	base := "/relay/" + tok + "/s2r/"
	owner, stranger := "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"

	do(t, "POST", base+"send", ip, encodeBatch([][]byte{[]byte("one")}))
	if r := do(t, "GET", base+"recv?rid="+owner, ip, nil); r.Code != 200 {
		t.Fatalf("owner's first poll: %d", r.Code)
	}
	do(t, "POST", base+"send", ip, encodeBatch([][]byte{[]byte("two")}))
	if r := do(t, "GET", base+"recv?rid="+stranger, ip, nil); r.Code != http.StatusConflict {
		t.Fatalf("stranger should get 409, got %d", r.Code)
	}
	if r := do(t, "GET", base+"recv", ip, nil); r.Code != http.StatusConflict {
		t.Fatalf("reader without an id should get 409 once claimed, got %d", r.Code)
	}
	r := do(t, "GET", base+"recv?rid="+owner, ip, nil)
	got, _ := decodeBatch(r.Body.Bytes())
	if r.Code != 200 || len(got) != 1 || string(got[0]) != "two" {
		t.Fatalf("owner lost the message the stranger tried to take: %d %q", r.Code, got)
	}
	// The other direction is separate and still unclaimed.
	do(t, "POST", "/relay/"+tok+"/r2s/send", ip, encodeBatch([][]byte{[]byte("back")}))
	if r := do(t, "GET", "/relay/"+tok+"/r2s/recv?rid="+stranger, ip, nil); r.Code != 200 {
		t.Fatalf("r2s should be claimable by another reader: %d", r.Code)
	}
}

func TestOldClientsWithoutReaderIDStillWork(t *testing.T) {
	tok, ip := uniq("l"), uniqIP()
	do(t, "POST", "/relay/"+tok+"/s2r/send", ip, encodeBatch([][]byte{[]byte("x")}))
	for i := 0; i < 2; i++ {
		if i == 1 {
			do(t, "POST", "/relay/"+tok+"/s2r/send", ip, encodeBatch([][]byte{[]byte("y")}))
		}
		if r := do(t, "GET", "/relay/"+tok+"/s2r/recv", ip, nil); r.Code != 200 {
			t.Fatalf("poll %d without rid: %d", i, r.Code)
		}
	}
}

func TestRejectsBadRequests(t *testing.T) {
	ip := uniqIP()
	tok := uniq("b")
	cases := []struct {
		method, path string
		want         int
	}{
		{"GET", "/relay/short/s2r/recv", 400},
		{"GET", "/relay/" + tok + "/x2y/recv", 400},
		{"GET", "/relay/" + tok + "/s2r/send", 400},
		{"POST", "/relay/" + tok + "/s2r/recv", 400},
		{"GET", "/relay/" + tok + "/s2r/recv?rid=NOT-HEX", 400},
		{"GET", "/relay/" + tok + "/s2r", 404},
		{"GET", "/other/" + tok + "/s2r/recv", 404},
	}
	for _, c := range cases {
		if r := do(t, c.method, c.path, ip, nil); r.Code != c.want {
			t.Errorf("%s %s: got %d, want %d", c.method, c.path, r.Code, c.want)
		}
	}
}

func TestRejectsMalformedAndOversizedBatches(t *testing.T) {
	ip := uniqIP()
	if r := do(t, "POST", "/relay/"+uniq("m")+"/s2r/send", ip, []byte{0, 2, 0, 9, 1}); r.Code != 400 {
		t.Errorf("truncated batch: %d", r.Code)
	}
	big := make([]byte, maxBatchBytes+1)
	if r := do(t, "POST", "/relay/"+uniq("m")+"/s2r/send", ip, big); r.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized batch: %d", r.Code)
	}
}

func TestQueueCapGives503(t *testing.T) {
	tok, ip := uniq("q"), uniqIP()
	pkt := bytes.Repeat([]byte{1}, 60000)
	batch := make([][]byte, 60) // ~3.6 MB per POST
	for i := range batch {
		batch[i] = pkt
	}
	body := encodeBatch(batch)
	var last int
	for i := 0; i < 12 && last != http.StatusServiceUnavailable; i++ {
		last = do(t, "POST", "/relay/"+tok+"/s2r/send", ip, body).Code
	}
	if last != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 once the 32 MiB queue is full, got %d", last)
	}
	// Draining gives the bytes back to the global budget.
	do(t, "GET", "/relay/"+tok+"/s2r/recv?rid=00000000000000aa", ip, nil)
	if r := do(t, "POST", "/relay/"+tok+"/s2r/send", ip, body); r.Code != 200 {
		t.Fatalf("send after drain: %d", r.Code)
	}
	do(t, "GET", "/relay/"+tok+"/s2r/recv?rid=00000000000000aa", ip, nil)
}

func TestNewSessionRateLimit(t *testing.T) {
	ip := uniqIP()
	codes := map[int]int{}
	for i := 0; i < 8; i++ {
		codes[do(t, "POST", "/relay/"+uniq("r")+"/s2r/send", ip, nil).Code]++
	}
	if codes[200] != 5 || codes[429] != 3 {
		t.Fatalf("burst of 5 new sessions per IP expected, got %v", codes)
	}
}

func TestCORS(t *testing.T) {
	req := httptest.NewRequest("OPTIONS", "/relay/"+uniq("o")+"/s2r/send", nil)
	req.Header.Set("Origin", "https://share.nlpdf.site")
	rec := httptest.NewRecorder()
	relayHandler(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://share.nlpdf.site" {
		t.Fatalf("preflight from the site: %d %v", rec.Code, rec.Header())
	}
	req = httptest.NewRequest("OPTIONS", "/relay/"+uniq("o")+"/s2r/send", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	cors(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("other origins must not get CORS headers")
	}
}

func TestClientIP(t *testing.T) {
	cases := map[string]string{
		"":                         unknownKey,
		"garbage":                  unknownKey,
		"1.2.3.4":                  "1.2.3.4",
		"1.2.3.4:5678":             "1.2.3.4",
		"::ffff:1.2.3.4":           "1.2.3.4",
		"2001:db8:1:2:3:4:5:6":     "2001:db8:1:2::/64",
		"[2001:db8:1:2:3:4:5:6]:9": "2001:db8:1:2::/64",
	}
	for in, want := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		if in != "" {
			req.Header.Set("X-Client-IP", in)
		}
		if got := clientIP(req); got != want {
			t.Errorf("clientIP(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDecodeBatchNeverPanics(t *testing.T) {
	body := encodeBatch([][]byte{[]byte("abc"), []byte("defgh")})
	for cut := 0; cut <= len(body); cut++ {
		decodeBatch(body[:cut])
	}
}
