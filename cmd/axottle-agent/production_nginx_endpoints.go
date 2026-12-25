package main

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

// Scan an already syntax-checked Nginx file for an explicit endpoint. This
// is separate from the closed grammar that authorizes editing a managed site.
func nginx8443Line(src string) (int, error) {
	invalid := errors.New("cannot parse Nginx configuration")
	if strings.IndexByte(src, 0) >= 0 {
		return 0, invalid
	}
	var args []string
	var blocks []string
	line, start := 1, 1
	for i := 0; i < len(src); {
		switch src[i] {
		case ' ', '\t', '\r':
			i++
			continue
		case '\n':
			line++
			i++
			continue
		case '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case '{':
			if len(args) == 0 {
				return 0, invalid
			}
			blocks = append(blocks, args[0])
			args = args[:0]
			i++
			continue
		case '}':
			if len(args) != 0 || len(blocks) == 0 {
				return 0, invalid
			}
			blocks = blocks[:len(blocks)-1]
			i++
			continue
		case ';':
			inMap := len(blocks) != 0 && blocks[len(blocks)-1] == "map"
			if nginxUses8443(args, inMap) {
				return start, nil
			}
			args = args[:0]
			i++
			continue
		}

		// Comments and block delimiters inside quoted or escaped arguments
		// are data. A variable such as ${name} must not start a block.
		if len(args) == 0 {
			start = line
		}
		var word strings.Builder
		var quote byte
		if src[i] == '"' || src[i] == '\'' {
			quote = src[i]
			i++
		}
		for i < len(src) {
			ch := src[i]
			if quote != 0 && ch == quote {
				quote = 0
				i++
				break
			}
			if quote == 0 && (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' ||
				ch == '{' && (i == 0 || src[i-1] != '$')) {
				break
			}
			if ch == '\\' {
				i++
				if i == len(src) {
					return 0, invalid
				}
				ch = src[i]
			}
			if ch == '\n' {
				line++
			}
			word.WriteByte(ch)
			i++
		}
		if quote != 0 {
			return 0, invalid
		}
		args = append(args, word.String())
	}
	if len(args) != 0 || len(blocks) != 0 {
		return 0, invalid
	}
	return 0, nil
}

// Check the address argument, never incidental numbers in options, log
// formats, paths or response bodies. An upstream server may be in an include.
func nginxUses8443(args []string, inMap bool) bool {
	if len(args) < 2 {
		return false
	}
	name, value := args[0], args[1]
	if inMap {
		return name != "include" && nginxEndpoint8443(value)
	}
	switch name {
	case "listen":
		return nginxPort8443(value) || nginxEndpoint8443(value)
	case "server", "pass", "auth_http", "ssl_stapling_responder", "ssl_ocsp_responder",
		"proxy_pass", "grpc_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "memcached_pass",
		"proxy_bind", "grpc_bind", "fastcgi_bind", "uwsgi_bind", "scgi_bind", "memcached_bind":
		return nginxEndpoint8443(value)
	case "resolver", "proxy_redirect":
		for _, addr := range args[1:] {
			if nginxEndpoint8443(addr) {
				return true
			}
		}
	case "set", "rewrite":
		return len(args) >= 3 && nginxEndpoint8443(args[2])
	case "return":
		if len(args) == 2 {
			return nginxEndpoint8443(value)
		}
		switch value {
		case "301", "302", "303", "307", "308":
			return nginxEndpoint8443(args[2])
		}
	}
	return false
}

func nginxEndpoint8443(addr string) bool {
	if scheme, rest, ok := strings.Cut(addr, "://"); ok && !strings.ContainsAny(scheme, "/?#: \t\r\n") {
		addr = rest
	} else {
		addr = strings.TrimPrefix(addr, "//")
	}
	if strings.HasPrefix(addr, "unix:") {
		return false
	}
	if i := strings.IndexAny(addr, "/?#"); i >= 0 {
		addr = addr[:i]
	}
	if strings.ContainsAny(addr, " \t\r\n") {
		return false
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	// A proxy URL can append $request_uri directly after the port.
	port, _, _ = strings.Cut(port, "$")
	return nginxPort8443(port)
}

func nginxPort8443(port string) bool {
	// Stream listeners can declare a contiguous range of ports.
	lo, hi, span := strings.Cut(port, "-")
	first, err := strconv.ParseUint(lo, 10, 16)
	if err != nil || !span {
		return err == nil && first == 8443
	}
	last, err := strconv.ParseUint(hi, 10, 16)
	return err == nil && first <= 8443 && last >= 8443
}
