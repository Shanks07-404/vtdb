// Package sitesim generates the pipelines the portfolio site sends to its
// store, following agent-portfolio's analytics code: one event per request
// (client.ts track), each request preceded by the rate-limit pair
// (limit.ts/store.ts hit), an HLEN when an open-ended site:/tag: field is
// present (route.ts fieldCount), then HINCRBY per field + EXPIRE
// (store.ts increment). Field names come from events.ts fieldsFor.
package sitesim

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"time"
)

// TTL is the site's 400-day expiry on day keys.
const TTL = 60 * 60 * 24 * 400

var (
	Modules   = []string{"projects", "experience", "skills", "research", "contact"}
	Personas  = []string{"recruiter", "engineer", "researcher", "curious"}
	Roles     = []string{"ml", "agents", "backend", "research"}
	Bands     = []string{"strong", "good", "partial", "weak", "unclear"}
	Commands  = []string{"nav", "persona", "report", "cv", "forget", "company", "role", "who", "ask", "unknown"}
	Projects  = []string{"agent-builder-platform", "rag-ids-integrity", "adaptive-iot-agent", "gradscope", "fourierlens", "car-price-pipeline", "project-hermes", "enterprise-sso", "senselink", "team-noor"}
	Companies = []string{"acme-ai", "g42", "careem", "noon"}
	Hosts     = []string{"news.ycombinator.com", "medium.com", "dev.to", "bits-pilani.ac.in", "kaggle.com"}
)

var sourceWeights = []struct {
	src string
	w   float64
}{
	{"direct", 30}, {"linkedin", 20}, {"github", 10}, {"google", 10}, {"instagram", 5}, {"x", 3},
	{"whatsapp", 4}, {"email", 3}, {"company", 5}, {"other", 8}, {"reddit", 1}, {"youtube", 1},
}

// Sim draws visitor sessions.
type Sim struct {
	R *rand.Rand
}

// New returns a simulator with a fixed seed.
func New(seed int64) *Sim { return &Sim{R: rand.New(rand.NewSource(seed))} }

func (s *Sim) pick(xs []string) string { return xs[s.R.Intn(len(xs))] }
func (s *Sim) p(x float64) bool        { return s.R.Float64() < x }

// Key is the day key.
func Key(day string) string { return "vt3:" + day }

// Day formats t as the site does (UTC date).
func Day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// Field is one counter increment.
type Field struct {
	Name string
	N    int64
}

// Increment is store.ts increment(fields): HINCRBY per field, then EXPIRE.
func Increment(day string, fields []Field) [][]string {
	var cmds [][]string
	for _, f := range fields {
		cmds = append(cmds, []string{"HINCRBY", Key(day), f.Name, strconv.FormatInt(f.N, 10)})
	}
	return append(cmds, []string{"EXPIRE", Key(day), strconv.Itoa(TTL)})
}

// RateLimit is store.ts hit(id, window).
func RateLimit(id string, window int) [][]string {
	k := "vt3:rl:" + id
	return [][]string{{"SET", k, "0", "EX", strconv.Itoa(window), "NX"}, {"INCR", k}}
}

// Read is the /admin dashboard's readDays.
func Read(days []string) [][]string {
	var cmds [][]string
	for _, d := range days {
		cmds = append(cmds, []string{"HGETALL", Key(d)})
	}
	return cmds
}

// Request is one HTTP request to /api/t: the pipelines it causes, in order.
type Request struct {
	At        time.Time
	Pipelines [][][]string
	Fields    []Field // what the increment adds (for bookkeeping)
}

func (s *Sim) id() string {
	b := make([]byte, 16)
	s.R.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)[:22]
}

func (s *Sim) request(at time.Time, client string, fields []Field) Request {
	day := Day(at)
	r := Request{At: at, Fields: fields}
	r.Pipelines = append(r.Pipelines, RateLimit(client, 60))
	for _, f := range fields {
		if len(f.Name) > 5 && (f.Name[:5] == "site:" || f.Name[:4] == "tag:") {
			r.Pipelines = append(r.Pipelines, [][]string{{"HLEN", Key(day)}})
			break
		}
	}
	r.Pipelines = append(r.Pipelines, Increment(day, fields))
	return r
}

func (s *Sim) source() string {
	total := 0.0
	for _, x := range sourceWeights {
		total += x.w
	}
	v := s.R.Float64() * total
	for _, x := range sourceWeights {
		if v -= x.w; v < 0 {
			return x.src
		}
	}
	return "direct"
}

// Visitor returns one visitor's session, starting at start: a visit, then
// opens, dwell flushes and the other events the site tracks, a few seconds
// to minutes apart.
func (s *Sim) Visitor(start time.Time) []Request {
	client := s.id()
	at := start
	var out []Request
	add := func(fields ...Field) {
		out = append(out, s.request(at, client, fields))
		at = at.Add(time.Duration(2+s.R.Intn(60)) * time.Second)
	}
	src := s.source()
	dev := "desktop"
	if s.p(0.4) {
		dev = "touch"
	}
	visit := []Field{{"visit", 1}, {"src:" + src, 1}, {"dev:" + dev, 1}}
	if src == "other" && s.p(0.7) {
		visit = append(visit, Field{"site:" + s.pick(Hosts), 1})
	}
	if s.p(0.1) {
		visit = append(visit, Field{"tag:" + s.pick([]string{"ig-bio", "li-post", "cv-pdf", "gh-readme"}), 1})
	}
	add(visit...)
	if src == "company" && s.p(0.8) {
		add(Field{"company:" + s.pick(Companies), 1})
	}
	if s.p(0.3) {
		add(Field{"persona:" + s.pick(Personas), 1})
	}
	opens := []int{0, 1, 1, 1, 2, 2, 2, 3, 3, 4, 5}[s.R.Intn(11)]
	for _, m := range s.R.Perm(len(Modules))[:opens] {
		add(Field{"open:" + Modules[m], 1})
		for f := 1 + s.R.Intn(3); f > 0; f-- {
			add(Field{"dwell:" + Modules[m], int64(2000 + s.R.Intn(240000))})
		}
		if Modules[m] == "projects" && s.p(0.4) {
			add(Field{"mission:" + s.pick(Projects), 1})
			if s.p(0.5) {
				add(Field{"trace:" + s.pick(Projects), 1})
			}
		}
	}
	if s.p(0.1) {
		add(Field{"role:" + s.pick(Roles), 1})
	}
	if s.p(0.06) {
		add(Field{"fit", 1}, Field{"fit:" + s.pick(Bands), 1})
	}
	if s.p(0.12) {
		add(Field{"cmd:" + s.pick(Commands), 1})
	}
	if s.p(0.08) {
		add(Field{"cv", 1})
	}
	if s.p(0.03) {
		add(Field{"email", 1})
	}
	return out
}

// DayTraffic returns every request of n visitors arriving over one UTC day (more
// in the daytime), sorted by time.
func (s *Sim) DayTraffic(day time.Time, n int) []Request {
	var all []Request
	base := day.UTC().Truncate(24 * time.Hour)
	for i := 0; i < n; i++ {
		// Bias arrivals toward 06:00–20:00 UTC (daytime in the UAE and Europe).
		h := 6 + s.R.NormFloat64()*4 + 7
		if h < 0 || h >= 24 {
			h = s.R.Float64() * 24
		}
		start := base.Add(time.Duration(h * float64(time.Hour)))
		for _, r := range s.Visitor(start) {
			if Day(r.At) == Day(base) { // a session that runs past midnight is cut off
				all = append(all, r)
			}
		}
	}
	sortByTime(all)
	return all
}

func sortByTime(rs []Request) {
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].At.Before(rs[j].At) })
}

// String describes a request compactly (for test failures).
func (r Request) String() string {
	return fmt.Sprintf("%s %v", r.At.UTC().Format(time.TimeOnly), r.Fields)
}
