package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// Limits bound what one request can ask for.
type Limits struct {
	MaxBody     int64 // bytes in a request body
	MaxCommands int   // commands in one pipeline
	MaxArgs     int   // arguments in one command, its name included
	MaxArgBytes int   // bytes in one argument
}

// DefaultLimits fit the portfolio's traffic with a wide margin.
var DefaultLimits = Limits{MaxBody: 64 << 10, MaxCommands: 512, MaxArgs: 64, MaxArgBytes: 8 << 10}

// ErrBadRequest wraps every parse failure.
var ErrBadRequest = errors.New("bad request")

func bad(f string, a ...any) error {
	return fmt.Errorf("%w: "+f, append([]any{ErrBadRequest}, a...)...)
}

// ParsePipeline decodes an Upstash-style pipeline body: a JSON array of
// commands, each a non-empty array of strings or numbers. Numbers become the
// string a JavaScript client would have sent (JSON.stringify of a number
// then String() on the server side), and integer literals are kept exactly.
// Anything else (null, booleans, objects, nesting, trailing data) is refused.
func ParsePipeline(body []byte, lim Limits) ([][]string, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := expectDelim(dec, '['); err != nil {
		return nil, explain(err, "body must be a JSON array of commands")
	}
	cmds := [][]string{}
	for dec.More() {
		if len(cmds) == lim.MaxCommands {
			return nil, bad("more than %d commands in one pipeline", lim.MaxCommands)
		}
		if err := expectDelim(dec, '['); err != nil {
			return nil, explain(err, fmt.Sprintf("command %d must be an array", len(cmds)))
		}
		var args []string
		for dec.More() {
			if len(args) == lim.MaxArgs {
				return nil, bad("command %d has more than %d arguments", len(cmds), lim.MaxArgs)
			}
			tok, err := dec.Token()
			if err != nil {
				return nil, bad("invalid JSON")
			}
			var s string
			switch v := tok.(type) {
			case string:
				s = v
			case json.Number:
				if s, err = numberArg(v); err != nil {
					return nil, bad("command %d: %v", len(cmds), err)
				}
			default:
				return nil, bad("command %d: arguments must be strings or numbers", len(cmds))
			}
			if len(s) > lim.MaxArgBytes {
				return nil, bad("command %d: argument longer than %d bytes", len(cmds), lim.MaxArgBytes)
			}
			args = append(args, s)
		}
		if err := expectDelim(dec, ']'); err != nil {
			return nil, bad("invalid JSON")
		}
		if len(args) == 0 {
			return nil, bad("command %d is empty", len(cmds))
		}
		cmds = append(cmds, args)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, bad("invalid JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, bad("trailing data after the pipeline")
	}
	return cmds, nil
}

var errUnexpected = errors.New("unexpected token")

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return errUnexpected
	}
	return nil
}

// explain reports a well-formed but wrongly shaped body with msg, and
// anything else (syntax errors, truncation) as invalid JSON.
func explain(err error, msg string) error {
	if errors.Is(err, errUnexpected) || err == io.EOF {
		return bad("%s", msg)
	}
	return bad("invalid JSON")
}

var intLiteral = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// numberArg turns a JSON number into the argument string. Integer literals
// are kept as written (so 64-bit counters survive); other numbers are
// formatted the way JavaScript's String(n) would, since the portfolio's
// client is JavaScript.
func numberArg(n json.Number) (string, error) {
	s := string(n)
	if intLiteral.MatchString(s) {
		if s == "-0" {
			return "0", nil
		}
		return s, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return "", fmt.Errorf("number %s is out of range", s)
	}
	return jsNumber(f), nil
}

// jsNumber formats like ECMAScript Number::toString (shortest round-trip
// digits; plain notation for 1e-6 <= |x| < 1e21, exponent notation outside).
func jsNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	if a := math.Abs(f); a >= 1e-6 && a < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	s := strconv.FormatFloat(f, 'e', -1, 64) // e.g. 1e+21, 1.5e-07
	mant, exp, _ := strings.Cut(s, "e")
	sign, digits := exp[:1], strings.TrimLeft(exp[1:], "0")
	return mant + "e" + sign + digits
}
