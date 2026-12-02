package compat

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Redis is a target speaking RESP2 to a real Redis server. A pipeline is
// sent the way Upstash's /pipeline runs it: every command in order on one
// connection, replies read back in order.
type Redis struct {
	conn net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
}

// DialRedis connects to addr (host:port).
func DialRedis(addr string) (*Redis, error) {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	return &Redis{conn: c, r: bufio.NewReader(c), w: bufio.NewWriter(c)}, nil
}

func (*Redis) Name() string   { return "redis" }
func (r *Redis) Close() error { return r.conn.Close() }

// Supported is the command set VT-DB implements.
var Supported = map[string]bool{"PING": true, "GET": true, "SET": true, "INCR": true, "DEL": true,
	"TTL": true, "EXPIRE": true, "HINCRBY": true, "HGETALL": true, "HLEN": true}

// safe reports whether a command may be sent to a real Redis: a supported
// command, or a deliberately unknown one (prefix NOPE, which no Redis
// command has). This keeps a run from ever executing something like
// FLUSHALL on a server that holds real data.
func safe(cmd []string) bool {
	name := strings.ToUpper(cmd[0])
	return Supported[name] || strings.HasPrefix(name, "NOPE")
}

func (r *Redis) Run(cmds [][]string) ([]Result, error) {
	for _, c := range cmds {
		if len(c) == 0 || !safe(c) {
			return nil, fmt.Errorf("compat: refusing to send %q to Redis", c)
		}
	}
	r.conn.SetDeadline(time.Now().Add(30 * time.Second))
	for _, c := range cmds {
		fmt.Fprintf(r.w, "*%d\r\n", len(c))
		for _, a := range c {
			fmt.Fprintf(r.w, "$%d\r\n%s\r\n", len(a), a)
		}
	}
	if err := r.w.Flush(); err != nil {
		return nil, err
	}
	out := make([]Result, len(cmds))
	for i := range cmds {
		v, err := r.read()
		if err != nil {
			return nil, err
		}
		if e, ok := v.(respError); ok {
			out[i] = Result{Err: string(e)}
		} else {
			out[i] = Result{Val: v}
		}
	}
	return out, nil
}

type respError string

func (r *Redis) line() (string, error) {
	s, err := r.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(s) < 2 || s[len(s)-2] != '\r' {
		return "", errors.New("resp: malformed line")
	}
	return s[:len(s)-2], nil
}

// read returns nil, int64, string, []any or respError.
func (r *Redis) read() (any, error) {
	l, err := r.line()
	if err != nil {
		return nil, err
	}
	if l == "" {
		return nil, errors.New("resp: empty line")
	}
	body := l[1:]
	switch l[0] {
	case '+':
		return body, nil
	case '-':
		return respError(body), nil
	case ':':
		return strconv.ParseInt(body, 10, 64)
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil || n < -1 {
			return nil, errors.New("resp: bad bulk length")
		}
		if n == -1 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r.r, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(body)
		if err != nil || n < -1 {
			return nil, errors.New("resp: bad array length")
		}
		if n == -1 {
			return nil, nil
		}
		arr := make([]any, n)
		for i := range arr {
			if arr[i], err = r.read(); err != nil {
				return nil, err
			}
		}
		return arr, nil
	}
	return nil, fmt.Errorf("resp: unknown reply type %q", l[0])
}
