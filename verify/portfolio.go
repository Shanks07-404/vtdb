package verify

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The portfolio policy encodes exactly what the site's analytics endpoint
// (agent-portfolio: src/app/api/t/route.ts, src/lib/analytics/{events,store}.ts)
// sends. Every event is validated by a closed zod schema and becomes fixed
// hash fields on today's key vt3:YYYY-MM-DD; one request is
//
//	HINCRBY vt3:<day> <field> <n>   × 1..100   (≤ 20 events × ≤ 5 fields)
//	EXPIRE  vt3:<day> 34560000                 (400 days)
//
// and the rate limiter sends SET vt3:rl:<22-char id> 0 EX <w> NX, INCR.

// PortfolioConfig tunes the portfolio verifiers. Zero values take defaults.
type PortfolioConfig struct {
	KeyPrefix       string        // "vt3:"
	TTL             int64         // 34560000
	MaxIncrements   int           // 100 HINCRBYs per pipeline
	MaxFieldsPerDay int           // 1500: the site stops adding site:/tag: fields here
	DayGrace        time.Duration // 10m: clock skew allowed around midnight UTC
	Projects        []string      // allowed mission:/trace: ids (nil: any slug)
	Companies       []string      // allowed company: slugs (nil: any slug)

	RatioCV, RatioEmail float64       // 0.25 per visit (the site sees ~8% and ~3%)
	Slack               float64       // 5: counts allowed before ratios apply
	OpensPerVisit       float64       // 20
	DwellPerOpen        time.Duration // 2h of dwell per module open

	RateFloor  int     // 60 write pipelines per minute per source, at least
	RateK      float64 // 6 standard deviations over the source's own baseline
	RateWindow int     // 60 minutes of history
}

func (c *PortfolioConfig) fill() {
	def := func(p *float64, v float64) {
		if *p == 0 {
			*p = v
		}
	}
	if c.KeyPrefix == "" {
		c.KeyPrefix = "vt3:"
	}
	if c.TTL == 0 {
		c.TTL = 60 * 60 * 24 * 400
	}
	if c.MaxIncrements == 0 {
		c.MaxIncrements = 100
	}
	if c.MaxFieldsPerDay == 0 {
		c.MaxFieldsPerDay = 1500
	}
	if c.DayGrace == 0 {
		c.DayGrace = 10 * time.Minute
	}
	def(&c.RatioCV, 0.25)
	def(&c.RatioEmail, 0.25)
	def(&c.Slack, 5)
	def(&c.OpensPerVisit, 20)
	if c.DwellPerOpen == 0 {
		c.DwellPerOpen = 2 * time.Hour
	}
	if c.RateFloor == 0 {
		c.RateFloor = 60
	}
	def(&c.RateK, 6)
	if c.RateWindow == 0 {
		c.RateWindow = 60
	}
}

// Portfolio returns the four verifiers for the site, in order: schema
// (range validation), correlation, history, protocol.
func Portfolio(cfg PortfolioConfig) []Verifier {
	cfg.fill()
	return []Verifier{&Schema{cfg: cfg}, &Correlation{cfg: cfg}, NewHistory(cfg), &Protocol{cfg: cfg}}
}

// NewPortfolioPolicy is the portfolio verifiers with the given exempt sources.
func NewPortfolioPolicy(cfg PortfolioConfig, exempt ...string) *Policy {
	return NewPolicy(exempt, Portfolio(cfg)...)
}

const (
	reSources = `direct|linkedin|instagram|x|facebook|threads|github|google|bing|duckduckgo|youtube|reddit|whatsapp|telegram|discord|slack|email|company|other`
	reModules = `projects|experience|skills|research|contact`
	reSlug    = `[a-z0-9]+(?:[-:][a-z0-9]+)*`
)

var (
	fieldRE = regexp.MustCompile(`^(?:visit|cv|email|fit` +
		`|src:(?:` + reSources + `)|dev:(?:desktop|touch)` +
		`|site:[a-z0-9-]+(?:\.[a-z0-9-]+)+|tag:[a-z0-9][a-z0-9_-]{0,30}` +
		`|open:(?:` + reModules + `)|dwell:(?:` + reModules + `)` +
		`|persona:(?:recruiter|engineer|researcher|curious)` +
		`|mission:` + reSlug + `|trace:` + reSlug + `|company:` + reSlug +
		`|role:(?:ml|agents|backend|research)|fit:(?:strong|good|partial|weak|unclear)` +
		`|cmd:(?:nav|persona|report|cv|forget|company|role|who|ask|unknown))$`)
	dayRE  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	rlIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
)

const maxDwellMs = 30 * 60 * 1000

// analytics is a pipeline split into what the site's endpoint would send.
type analytics struct {
	incs  []inc            // HINCRBY on day keys, in order
	keys  map[string]bool  // day keys touched by HINCRBY
	delta map[string]int64 // per day key|field: sum of valid increments
	other []int            // indexes of every other write command
}

type inc struct {
	key, day, field, raw string
	n                    int64
	ok                   bool // raw parsed as an integer
}

func (c *PortfolioConfig) dayOf(key string) (string, bool) {
	if !strings.HasPrefix(key, c.KeyPrefix) {
		return "", false
	}
	d := key[len(c.KeyPrefix):]
	if !dayRE.MatchString(d) {
		return "", false
	}
	if _, err := time.Parse("2006-01-02", d); err != nil {
		return "", false
	}
	return d, true
}

func (c *PortfolioConfig) split(w *Write) analytics {
	a := analytics{keys: map[string]bool{}, delta: map[string]int64{}}
	for i, cmd := range w.Cmds {
		if len(cmd) == 0 || readOnly[cmd[0]] {
			continue
		}
		if cmd[0] == "HINCRBY" && len(cmd) == 4 {
			if day, ok := c.dayOf(cmd[1]); ok {
				n, err := strconv.ParseInt(cmd[3], 10, 64)
				in := inc{key: cmd[1], day: day, field: cmd[2], raw: cmd[3], n: n, ok: err == nil}
				a.incs = append(a.incs, in)
				a.keys[cmd[1]] = true
				if in.ok {
					a.delta[cmd[1]+"\x00"+cmd[2]] += n
				}
				continue
			}
		}
		a.other = append(a.other, i)
	}
	return a
}

// ---- 1. Schema: range validation ----

// Schema checks every increment against the site's closed event schema:
// known field names only, increments of exactly 1 (dwell: 0–30 min in ms),
// at most 100 per pipeline, today's day key only, and the cap on
// open-ended fields. Malformed writes are rejected; a write to another day
// is quarantined (backfills should come from an exempt source).
type Schema struct{ cfg PortfolioConfig }

func (*Schema) Name() string { return "schema" }

func (s *Schema) Check(w *Write, v View) (Verdict, error) {
	a := s.cfg.split(w)
	var vd Verdict
	reject := func(f string, args ...any) {
		vd.Action = Reject
		vd.Reasons = append(vd.Reasons, fmt.Sprintf(f, args...))
	}
	if len(a.incs) > s.cfg.MaxIncrements {
		reject("%d increments in one pipeline (max %d)", len(a.incs), s.cfg.MaxIncrements)
	}
	allowed := func(list []string, id string) bool {
		if list == nil {
			return true
		}
		for _, x := range list {
			if x == id {
				return true
			}
		}
		return false
	}
	newOpen := map[string]map[string]bool{}
	for _, in := range a.incs {
		f := in.field
		switch {
		case len(f) > 70 || !fieldRE.MatchString(f):
			reject("unknown field %q", f)
			continue
		case strings.HasPrefix(f, "mission:") && !allowed(s.cfg.Projects, f[8:]),
			strings.HasPrefix(f, "trace:") && !allowed(s.cfg.Projects, f[6:]),
			strings.HasPrefix(f, "company:") && !allowed(s.cfg.Companies, f[8:]):
			reject("unknown id in field %q", f)
			continue
		case !in.ok:
			reject("increment %q for %q is not an integer", in.raw, f)
			continue
		case strings.HasPrefix(f, "dwell:") && (in.n < 0 || in.n > maxDwellMs):
			reject("dwell increment %d ms out of range for %q", in.n, f)
		case !strings.HasPrefix(f, "dwell:") && in.n != 1:
			reject("increment %d for %q (the site only adds 1)", in.n, f)
		}
		if strings.HasPrefix(f, "site:") || strings.HasPrefix(f, "tag:") {
			if newOpen[in.key] == nil {
				newOpen[in.key] = map[string]bool{}
			}
			newOpen[in.key][f] = true
		}
	}
	for key, fields := range newOpen {
		h, err := v.HashGetAll(key)
		if err != nil {
			return Verdict{}, err
		}
		added := 0
		for f := range fields {
			if _, ok := h[f]; !ok {
				added++
			}
		}
		if added > 0 && len(h)+added > s.cfg.MaxFieldsPerDay {
			reject("%s already has %d fields; the site stops adding site:/tag: fields at %d", key, len(h), s.cfg.MaxFieldsPerDay)
		}
	}
	if vd.Action == Reject {
		vd.Score = 1
		return vd, nil
	}
	today := w.Time.UTC().Format("2006-01-02")
	for key := range a.keys {
		day, _ := s.cfg.dayOf(key)
		if day == today {
			continue
		}
		near := w.Time.UTC().Add(-s.cfg.DayGrace).Format("2006-01-02") == day || w.Time.UTC().Add(s.cfg.DayGrace).Format("2006-01-02") == day
		if !near {
			vd.Action = Quarantine
			vd.Score = 1
			vd.Reasons = append(vd.Reasons, fmt.Sprintf("write to %s, but the server's day is %s", day, today))
		}
	}
	return vd, nil
}

// ---- 2. Cross-field correlation ----

// Correlation checks the day's counters as they would be after the
// pipeline: CV downloads and email clicks can't run far ahead of visits,
// module opens are bounded per visit, and time spent in a module needs
// opens of it. A pipeline is quarantined only if it increments a field in a
// violated relation, so one bad counter doesn't block unrelated traffic.
type Correlation struct{ cfg PortfolioConfig }

func (*Correlation) Name() string { return "correlation" }

func (c *Correlation) Check(w *Write, v View) (Verdict, error) {
	a := c.cfg.split(w)
	var vd Verdict
	for key := range a.keys {
		h, err := v.HashGetAll(key)
		if err != nil {
			return Verdict{}, err
		}
		val := func(f string) float64 {
			n, _ := strconv.ParseFloat(h[f], 64)
			return n + float64(a.delta[key+"\x00"+f])
		}
		touched := func(pred func(string) bool) bool {
			for _, in := range a.incs {
				if in.key == key && pred(in.field) {
					return true
				}
			}
			return false
		}
		is := func(name string) func(string) bool { return func(f string) bool { return f == name } }
		visits := val("visit")
		flag := func(excess float64, f string, args ...any) {
			vd.Action = Quarantine
			vd.Score = math.Max(vd.Score, excess)
			vd.Reasons = append(vd.Reasons, fmt.Sprintf(f, args...))
		}
		for _, r := range []struct {
			field string
			ratio float64
		}{{"cv", c.cfg.RatioCV}, {"email", c.cfg.RatioEmail}} {
			limit := r.ratio*visits + c.cfg.Slack
			if n := val(r.field); n > limit && touched(is(r.field)) {
				flag(n/limit-1, "%s %s %.0f vs %.0f visits (limit %.0f)", key, r.field, n, visits, limit)
			}
		}
		opens := 0.0
		for _, m := range strings.Split(reModules, "|") {
			opens += val("open:" + m)
		}
		if limit := c.cfg.OpensPerVisit*visits + c.cfg.Slack; opens > limit && touched(func(f string) bool { return strings.HasPrefix(f, "open:") }) {
			flag(opens/limit-1, "%s %.0f module opens vs %.0f visits (limit %.0f)", key, opens, visits, limit)
		}
		perOpen := float64(c.cfg.DwellPerOpen.Milliseconds())
		for _, m := range strings.Split(reModules, "|") {
			d, o := val("dwell:"+m), val("open:"+m)
			if !touched(is("dwell:" + m)) {
				continue
			}
			if d > 0 && o == 0 {
				flag(1, "%s dwell:%s without any open:%s", key, m, m)
			} else if d > o*perOpen {
				flag(d/(o*perOpen)-1, "%s dwell:%s %.0f ms over %.0f opens (limit %v each)", key, m, d, o, c.cfg.DwellPerOpen)
			}
		}
	}
	return vd, nil
}

// ---- 3. Consistency with history ----

// History compares each source's write rate with its own recent past:
// write pipelines attempted this minute against the mean + K·sd of what was
// accepted in each of the previous RateWindow minutes, and never below
// RateFloor. The baseline learns only from accepted pipelines in minutes
// where nothing was refused, so a flood can't raise its own limit (not even
// with the part of it that got through); the current minute counts every
// attempt, so a flood keeps being seen as one. State is in memory: after a restart the
// floor applies until a baseline builds up again.
type History struct {
	cfg PortfolioConfig
	mu  sync.Mutex
	src map[string]*rate
}

type rate struct {
	minute   int64           // newest minute seen (Unix minutes)
	accepted map[int64]int64 // minute -> accepted pipelines (the baseline)
	attempts map[int64]int64 // minute -> all verified pipelines
}

// NewHistory builds the history verifier.
func NewHistory(cfg PortfolioConfig) *History {
	cfg.fill()
	return &History{cfg: cfg, src: map[string]*rate{}}
}

func (*History) Name() string { return "history" }

func (h *History) Check(w *Write, _ View) (Verdict, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := w.Time.Unix() / 60
	r := h.src[w.Source]
	cur := int64(1)
	var sum, sq float64
	n := float64(h.cfg.RateWindow)
	if r != nil {
		cur += r.attempts[now]
		for m := now - int64(h.cfg.RateWindow); m < now; m++ {
			if r.attempts[m] > r.accepted[m] {
				n-- // a minute in which writes were refused doesn't teach the baseline
				continue
			}
			x := float64(r.accepted[m])
			sum += x
			sq += x * x
		}
	}
	mean, sd := 0.0, 0.0
	if n > 0 {
		mean = sum / n
		sd = math.Sqrt(math.Max(0, sq/n-mean*mean))
	}
	limit := math.Max(float64(h.cfg.RateFloor), mean+h.cfg.RateK*sd)
	if float64(cur) > limit {
		return Verdict{Action: Quarantine, Score: float64(cur)/limit - 1, Reasons: []string{
			fmt.Sprintf("%d write pipelines from %s this minute; its accepted rate over the last %d minutes averages %.1f (sd %.1f), limit %.0f", cur, w.Source, h.cfg.RateWindow, mean, sd, limit)}}, nil
	}
	return Verdict{}, nil
}

// Observe counts every verified pipeline as an attempt, and accepted ones
// in the baseline.
func (h *History) Observe(w *Write, final Action) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := w.Time.Unix() / 60
	r := h.src[w.Source]
	if r == nil {
		r = &rate{accepted: map[int64]int64{}, attempts: map[int64]int64{}}
		h.src[w.Source] = r
	}
	r.attempts[now]++
	if final == Accept {
		r.accepted[now]++
	}
	if now != r.minute {
		r.minute = now
		for _, b := range []map[int64]int64{r.accepted, r.attempts} {
			for m := range b {
				if m < now-int64(h.cfg.RateWindow) {
					delete(b, m)
				}
			}
		}
	}
}

// ---- 4. Protocol consistency ----

// Protocol checks the pipeline has a shape the site's code can produce:
// an analytics write (HINCRBY × n on one day key, then EXPIRE of that key
// to 400 days, with each event's fields together: one src: and one dev: per
// visit, site: only with src:other, one fit:<band> per fit) or a rate-limit
// pair (SET vt3:rl:<id> 0 EX w NX; INCR). Destructive commands on analytics
// keys are rejected; any other shape is quarantined.
type Protocol struct{ cfg PortfolioConfig }

func (*Protocol) Name() string { return "protocol" }

func (p *Protocol) Check(w *Write, _ View) (Verdict, error) {
	a := p.cfg.split(w)
	var vd Verdict
	quarantine := func(f string, args ...any) {
		if vd.Action < Quarantine {
			vd.Action = Quarantine
		}
		vd.Reasons = append(vd.Reasons, fmt.Sprintf(f, args...))
	}
	// Destructive commands on analytics data: the site never sends them.
	for _, i := range a.other {
		c := w.Cmds[i]
		if len(c) >= 2 && (strings.HasPrefix(c[1], p.cfg.KeyPrefix) && !strings.HasPrefix(c[1], p.cfg.KeyPrefix+"rl:")) &&
			c[0] != "EXPIRE" && c[0] != "HINCRBY" {
			vd.Action = Reject
			vd.Reasons = append(vd.Reasons, fmt.Sprintf("%s on analytics key %q", c[0], c[1]))
		}
		if c[0] == "DEL" {
			for _, k := range c[1:] {
				if _, ok := p.cfg.dayOf(k); ok {
					vd.Action = Reject
					vd.Reasons = append(vd.Reasons, fmt.Sprintf("DEL of analytics key %q", k))
				}
			}
		}
	}
	if vd.Action == Reject {
		vd.Score = 1
		return vd, nil
	}
	if p.rateLimit(w) {
		return vd, nil
	}
	switch {
	case len(a.incs) == 0:
		quarantine("not a shape the site sends (%d commands, none an analytics increment)", len(w.Cmds))
	case len(a.keys) != 1:
		quarantine("increments %d different day keys in one pipeline", len(a.keys))
	default:
		key := a.incs[0].key
		last := w.Cmds[len(w.Cmds)-1]
		ok := len(a.other) == 1 && a.other[0] == len(w.Cmds)-1 && len(last) == 3 && last[0] == "EXPIRE" && last[1] == key
		for i := 0; i < len(w.Cmds)-1 && ok; i++ {
			if w.Cmds[i][0] != "HINCRBY" {
				ok = false
			}
		}
		if !ok {
			quarantine("expected HINCRBY × n then one EXPIRE of the same key")
		} else if last[2] != strconv.FormatInt(p.cfg.TTL, 10) {
			quarantine("EXPIRE %s %s, the site always sets %d", key, last[2], p.cfg.TTL)
		}
		count := map[string]int{}
		for _, in := range a.incs {
			f := in.field
			switch {
			case f == "visit", f == "fit", f == "src:other":
				count[f]++
			}
			if pre, _, ok := strings.Cut(f, ":"); ok {
				count[pre+":"]++
			}
		}
		if count["visit"] != count["src:"] || count["visit"] != count["dev:"] {
			quarantine("%d visit, %d src:, %d dev: increments (each visit event adds one of each)", count["visit"], count["src:"], count["dev:"])
		}
		if count["site:"] > count["src:other"] {
			quarantine("%d site: increments with %d src:other (site: only comes with src:other)", count["site:"], count["src:other"])
		}
		if count["fit"] != count["fit:"] {
			quarantine("%d fit and %d fit:<band> increments (each fit event adds one of each)", count["fit"], count["fit:"])
		}
	}
	if vd.Action != Accept {
		vd.Score = 1
	}
	return vd, nil
}

func (p *Protocol) rateLimit(w *Write) bool {
	if len(w.Cmds) != 2 {
		return false
	}
	s, i := w.Cmds[0], w.Cmds[1]
	if len(s) != 6 || s[0] != "SET" || len(i) != 2 || i[0] != "INCR" || s[1] != i[1] {
		return false
	}
	id, ok := strings.CutPrefix(s[1], p.cfg.KeyPrefix+"rl:")
	secs, err := strconv.Atoi(s[4])
	return ok && rlIDRE.MatchString(id) && s[2] == "0" && strings.EqualFold(s[3], "EX") && err == nil &&
		secs >= 1 && secs <= 3600 && strings.EqualFold(s[5], "NX")
}
