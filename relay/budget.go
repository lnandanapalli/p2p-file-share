package main

// ---- egress budget ----
//
// Azure bills data the relay sends OUT (to receivers); data coming in is
// free. Relayed transfers make the relay send out roughly the whole file,
// so without a cap anyone can run up the bill. This file adds three caps:
//
//   - RELAY_MONTHLY_MAX_GB: total bytes the relay may send out per calendar
//     month (UTC). Default 50, half of Azure's free 100 GB/month, leaving
//     the rest for other apps in the subscription. 0 = no monthly cap.
//   - RELAY_SESSION_MAX_MB: bytes one session (one transfer) may push
//     through the relay. Default 128. 0 = no per-session cap.
//   - RELAY_IP_MAX_MB: bytes one client IP (an IPv6 /64) may push through
//     the relay per calendar month. Default 512. 0 = no per-IP cap. The
//     shared "unknown" bucket gets unknownScale times this.
//
// Once a cap is reached, POSTs to /send get 403 "relay quota reached",
// EXCEPT for the first handshakeAllowance bytes of each session. That keeps
// short-code handshakes (SPAKE2 + address/WebRTC offer swap, a few KB)
// working, so direct peer-to-peer transfers, which cost nothing, still work
// after the monthly budget is spent. Only relayed file data is refused.
//
// That allowance is per session, and anyone can open a new session every
// few seconds, so handshake-sized traffic alone could still run up the bill
// without end. Past the monthly cap plus handshakeReserve (a tenth of it),
// everything is refused, handshakes too, until the next month. Real
// handshakes are a few KB each, so only abuse gets that far.
//
// The monthly counter is kept in memory and, if RELAY_USAGE_FILE is set,
// saved there every sweep so it survives restarts. On App Service (custom
// container) point it at persistent storage, e.g. /home/relay-usage.json
// with WEBSITES_ENABLE_APP_SERVICE_STORAGE=true.

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMonthlyMaxGB = 50
	defaultSessionMaxMB = 128
	defaultIPMaxMB      = 512

	// Most client IPs tracked per month. Past this, new IPs can't relay
	// file data (handshakes still work) until next month; the monthly cap
	// bounds the bill either way.
	maxTrackedIPs = 100000

	// Bytes each session may always relay, even past a cap. Handshakes are
	// a few KB; this leaves plenty of room without allowing real transfers.
	handshakeAllowance = 256 << 10

	// Past monthlyMax, handshakes may use this fraction of it more (see the
	// top of the file); after that the relay refuses everything.
	handshakeReserveDiv = 10

	// Rough per-response cost of HTTP headers + TLS framing, added to each
	// /recv response so the count errs on the high side.
	respOverhead = 300
)

type budget struct {
	mu          sync.Mutex
	month       string // "2026-12" (UTC)
	sent        int64  // bytes sent out this month
	monthlyMax  int64  // 0 = unlimited
	sessionMax  int64  // 0 = unlimited
	ipMax       int64  // 0 = unlimited
	perIP       map[string]int64
	file        string // "" = memory only
	dirty       bool
	warnedMonth string
	now         func() time.Time
}

var egress = newBudgetFromEnv()

func envInt(name string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		log.Printf("WARNING: %s=%q is not a non-negative integer; using %d", name, v, def)
		return def
	}
	return n
}

func newBudgetFromEnv() *budget {
	b := &budget{
		monthlyMax: envInt("RELAY_MONTHLY_MAX_GB", defaultMonthlyMaxGB) * 1_000_000_000,
		sessionMax: envInt("RELAY_SESSION_MAX_MB", defaultSessionMaxMB) * 1_000_000,
		ipMax:      envInt("RELAY_IP_MAX_MB", defaultIPMaxMB) * 1_000_000,
		perIP:      map[string]int64{},
		file:       strings.TrimSpace(os.Getenv("RELAY_USAGE_FILE")),
		now:        time.Now,
	}
	b.month = b.currentMonth()
	b.load()
	return b
}

func (b *budget) currentMonth() string { return b.now().UTC().Format("2006-01") }

// rollover resets the counter when a new month starts. Caller holds b.mu.
func (b *budget) rollover() {
	if m := b.currentMonth(); m != b.month {
		b.month, b.sent, b.dirty = m, 0, true
		b.perIP = map[string]int64{}
	}
}

// addSent records bytes the relay sent out.
func (b *budget) addSent(n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rollover()
	b.sent += int64(n)
	b.dirty = true
	if b.monthlyMax > 0 && b.sent >= b.monthlyMax && b.warnedMonth != b.month {
		b.warnedMonth = b.month
		log.Printf("relay: monthly egress cap reached (%d bytes in %s); relayed transfers are refused until next month, handshakes still work", b.sent, b.month)
	}
}

// allowPush reports whether client ip, in a session that has already pushed
// sessionBytes, may push `added` more. The first handshakeAllowance bytes of
// every session are always allowed and never count against the IP.
//
// Once the month's egress passes the cap plus the handshake reserve, nothing
// is allowed, not even handshakes.
func (b *budget) allowPush(ip string, sessionBytes, added int64) bool {
	total := sessionBytes + added
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rollover()
	if b.monthlyMax > 0 && b.sent >= b.monthlyMax+b.monthlyMax/handshakeReserveDiv {
		return false
	}
	if total <= handshakeAllowance {
		return true
	}
	if b.sessionMax > 0 && total > b.sessionMax {
		return false
	}
	if b.monthlyMax > 0 && b.sent >= b.monthlyMax {
		return false
	}
	if b.ipMax > 0 {
		limit := b.ipMax
		if ip == unknownKey {
			limit *= unknownScale
		}
		used, ok := b.perIP[ip]
		if !ok && len(b.perIP) >= maxTrackedIPs {
			return false
		}
		if used+added > limit {
			return false
		}
	}
	return true
}

// recordPush charges bytes a session actually queued to its client IP,
// skipping the part that falls inside the session's handshake allowance.
func (b *budget) recordPush(ip string, sessionBefore, added int64) {
	if b.ipMax == 0 {
		return
	}
	charge := sessionBefore + added - max(sessionBefore, handshakeAllowance)
	if charge <= 0 {
		return
	}
	charge = min(charge, added)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rollover()
	if b.perIP == nil {
		b.perIP = map[string]int64{}
	}
	b.perIP[ip] += charge
	b.dirty = true
}

func (b *budget) snapshot() (string, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rollover()
	return b.month, b.sent
}

type usageFile struct {
	Month     string           `json:"month"`
	BytesSent int64            `json:"bytes_sent"`
	PerIP     map[string]int64 `json:"per_ip,omitempty"`
}

func (b *budget) load() {
	if b.file == "" {
		return
	}
	data, err := os.ReadFile(b.file)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("WARNING: can't read %s: %v (starting the month's count at 0)", b.file, err)
		}
		return
	}
	var u usageFile
	if err := json.Unmarshal(data, &u); err != nil {
		log.Printf("WARNING: %s is not valid usage JSON: %v (starting at 0)", b.file, err)
		return
	}
	if u.Month == b.month {
		if u.BytesSent > 0 {
			b.sent = u.BytesSent
		}
		for ip, n := range u.PerIP {
			if n > 0 && len(b.perIP) < maxTrackedIPs {
				b.perIP[ip] = n
			}
		}
	}
}

// save writes the counter if it changed. Atomic: temp file + rename.
func (b *budget) save() {
	if b.file == "" {
		return
	}
	b.mu.Lock()
	if !b.dirty {
		b.mu.Unlock()
		return
	}
	data, _ := json.Marshal(usageFile{Month: b.month, BytesSent: b.sent, PerIP: b.perIP})
	b.dirty = false
	b.mu.Unlock()

	tmp := b.file + ".tmp"
	err := os.MkdirAll(filepath.Dir(b.file), 0o755)
	if err == nil {
		err = os.WriteFile(tmp, data, 0o644)
	}
	if err == nil {
		err = os.Rename(tmp, b.file)
	}
	if err != nil {
		log.Printf("WARNING: can't save egress usage to %s: %v", b.file, err)
		b.mu.Lock()
		b.dirty = true
		b.mu.Unlock()
	}
}
