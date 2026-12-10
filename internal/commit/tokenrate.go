package commit

import (
	"fmt"
	"math"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// The per-token request rate (A-5711): each valid API token may make token-request-rate requests a minute,
// with token-request-burst at once, to the REST API and the MCP endpoint together. It is a token bucket per
// token id, in memory, checked after the token has been authenticated, so it holds only tokens that exist
// and a bad token never reaches it (that is login-rate's and the lockout's). A request over it is refused
// with 429 and Retry-After, counted on the token and in all, and audited at most once a minute per token.
// It is not a failed login: it touches neither the lockout nor the web process's login-rate.

// tokenRates is the buckets, by token id.
type tokenRates struct {
	mu    sync.Mutex
	b     map[string]*tokenBucket
	total int64 // requests refused for the rate, all tokens, since the core started
}

type tokenBucket struct {
	tokens      float64
	at          time.Time // when tokens was last brought up to date
	limited     int64     // requests refused for the rate, since the core started
	lastLimited time.Time
	auditedAt   time.Time // the last token.rate-limited entry
	suppressed  int       // refusals not audited one by one since
}

// maxTokenBuckets bounds the table. Only an authenticated token gets a bucket, so it holds at most the
// tokens that exist, and tokens removed since; past it the full, idle buckets are dropped first.
const maxTokenBuckets = 4096

// TokenRate is the per-token limit in force: requests a minute (0 is no limit) and the burst.
func (e *Engine) TokenRate() (perMinute, burst int) {
	_, cfg := e.Running()
	r, _ := cfg.Row(system.APIServicePath, schema.SingletonID)
	get := func(n string) int {
		if v := r.Get(n); !v.IsZero() {
			return int(v.Int())
		}
		return int(system.Default(&system.APIService, n).Int())
	}
	return get("token-request-rate"), get("token-request-burst")
}

// TokenRequest takes one request for an authenticated token from its bucket. It returns nil when the
// request may go on, and otherwise a refusal (ErrRateLimited, E-TOKEN-10) with how long to wait. An actor
// with no token id is not a token's and is never held by it.
func (e *Engine) TokenRequest(a Actor) (retryAfter time.Duration, err error) {
	if a.TokenID == "" {
		return 0, nil
	}
	rate, burst := e.TokenRate()
	if rate <= 0 {
		return 0, nil
	}
	burst = max(burst, 1)
	now := e.now()
	perSec := float64(rate) / 60
	t := &e.tokRate
	t.mu.Lock()
	if t.b == nil {
		t.b = map[string]*tokenBucket{}
	}
	b := t.b[a.TokenID]
	if b == nil {
		if len(t.b) >= maxTokenBuckets {
			t.sweep(now, perSec, burst)
		}
		b = &tokenBucket{tokens: float64(burst), at: now}
		t.b[a.TokenID] = b
	}
	if el := now.Sub(b.at).Seconds(); el > 0 {
		b.tokens = math.Min(float64(burst), b.tokens+el*perSec)
	}
	b.at = now
	if b.tokens > float64(burst) { // the burst was lowered since
		b.tokens = float64(burst)
	}
	if b.tokens >= 1 {
		b.tokens--
		t.mu.Unlock()
		return 0, nil
	}
	wait := time.Duration(math.Ceil((1-b.tokens)/perSec)) * time.Second
	wait = max(wait, time.Second)
	b.limited++
	b.lastLimited = now
	t.total++
	audit := b.auditedAt.IsZero() || now.Sub(b.auditedAt) >= time.Minute
	more := b.suppressed
	if audit {
		b.auditedAt, b.suppressed = now, 0
	} else {
		b.suppressed++
	}
	t.mu.Unlock()
	if audit {
		d := fmt.Sprintf("token fwt_%s is over its request rate of %d a minute, burst %d", a.TokenID, rate, burst)
		if more > 0 {
			d += fmt.Sprintf("; %d more refused for the rate since the last entry were not recorded one by one", more)
		}
		e.mustAudit(store.AuditEntry{Event: "token.rate-limited", User: a.User, Group: a.Group, Via: "api", Token: a.Token, Source: auditBound(a.Source, 64), Result: "denied", Detail: d})
	}
	return wait, refuse(ErrRateLimited, "E-TOKEN-10", "token-rate", system.APIServicePath,
		fmt.Sprintf("this token is over the API's request rate of %d a minute (burst %d): wait %d seconds and try again", rate, burst, int(wait.Seconds())))
}

// sweep drops the buckets that are full again and have no audit mark in the last minute: forgetting them
// changes nothing a request would see.
func (t *tokenRates) sweep(now time.Time, perSec float64, burst int) {
	for id, b := range t.b {
		full := b.tokens+now.Sub(b.at).Seconds()*perSec >= float64(burst)
		if full && now.Sub(b.auditedAt) >= time.Minute && b.limited == 0 {
			delete(t.b, id)
		}
	}
	if len(t.b) < maxTokenBuckets {
		return
	}
	for id, b := range t.b {
		if b.tokens+now.Sub(b.at).Seconds()*perSec >= float64(burst) && now.Sub(b.auditedAt) >= time.Minute {
			delete(t.b, id)
		}
	}
}

// TokenRateLimited is how many requests have been refused for the per-token rate, all tokens, since the
// core started: the api service's refused-token-rate.
func (e *Engine) TokenRateLimited() int64 {
	e.tokRate.mu.Lock()
	defer e.tokRate.mu.Unlock()
	return e.tokRate.total
}

// tokenRateStatus is one token's count of requests refused for the rate, and when the last was.
func (e *Engine) tokenRateStatus(id string) (int64, time.Time) {
	e.tokRate.mu.Lock()
	defer e.tokRate.mu.Unlock()
	if b := e.tokRate.b[id]; b != nil {
		return b.limited, b.lastLimited
	}
	return 0, time.Time{}
}
