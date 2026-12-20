// Package siterecovery adds the node-side reconciler to successful native node installs.
package siterecovery

import (
	"bytes"
	_ "embed"
	"fmt"
)

//go:embed install.sh
var install string

//go:embed recover.py
var helper string

//go:embed renew-nginx.sh
var renewHook string

// Script renders the node-local site recovery installer.
func Script() string {
	var out bytes.Buffer
	out.WriteString("set -eu\nwork=$(mktemp -d)\ntrap 'rm -rf -- \"$work\"' EXIT\n")
	for _, file := range []struct{ name, content string }{{"recover.py", helper}, {"install.sh", install}, {"renew-nginx.sh", renewHook}} {
		fmt.Fprintf(&out, "cat >\"$work/%s\" <<'AXOTTLE_SITE_PAYLOAD'\n%s\nAXOTTLE_SITE_PAYLOAD\n", file.name, file.content)
	}
	out.WriteString("sh \"$work/install.sh\"\n")
	return out.String()
}
