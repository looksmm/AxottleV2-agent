package main

import (
	"context"
	"errors"
	"strings"
)

// Two virtual hosts can share one listening socket. Neither ss nor nginx -t
// alone proves that retiring the site's 8443 will actually free the port.
// Keep the expanded configuration in memory only, with a hard output limit.
func verifySiteConfig(ctx context.Context, path, body string) error {
	dump, ok := boundedNodeOutput(ctx, 2<<20, "/usr/sbin/nginx", "-T", "-c", "/etc/nginx/nginx.conf")
	if !ok {
		return errors.New("cannot verify loaded Nginx files with nginx -T")
	}
	return checkSiteDump(dump, path, body)
}

func checkSiteDump(dump, path, body string) error {
	const header = "# configuration file "
	marker := header + path + ":\n"
	before, rest, ok := strings.Cut(dump, marker)
	if !ok || !strings.HasSuffix(before, "\n") || strings.Contains(rest, marker) {
		return errors.New("registered site not uniquely included by Nginx")
	}
	after, ok := strings.CutPrefix(rest, body+"\n")
	if !ok || after != "" && !strings.HasPrefix(after, header) {
		return errors.New("Nginx did not load the expected site revision")
	}
	// Deliberately conservative. A reference elsewhere could be a listen
	// directive or a dependency (e.g. an upstream). Never edit that file.
	if strings.Contains(before, "8443") || strings.Contains(after, "8443") {
		return errors.New("another Nginx configuration references 8443, manual review required")
	}
	return nil
}
