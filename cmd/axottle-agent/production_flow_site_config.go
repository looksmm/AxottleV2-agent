package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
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

const nginxDumpHeader = "# configuration file "

func checkSiteDump(dump, path, body string) error {
	marker := nginxDumpHeader + path + ":\n"
	before, rest, ok := strings.Cut(dump, marker)
	if !ok || !strings.HasSuffix(before, "\n") || strings.Contains(rest, marker) {
		return errors.New("registered site not uniquely included by Nginx")
	}
	after, ok := strings.CutPrefix(rest, body+"\n")
	if !ok || after != "" && !strings.HasPrefix(after, nginxDumpHeader) {
		return errors.New("Nginx did not load the expected site revision")
	}
	if err := checkOtherSiteFiles(before); err != nil {
		return err
	}
	return checkOtherSiteFiles(after)
}

// nginx -T prints each included file separately. Count from the first line
// after its header. Only the filename and line may leave the node.
func checkOtherSiteFiles(dump string) error {
	for dump != "" {
		header, body, ok := strings.Cut(dump, "\n")
		file, prefix := strings.CutPrefix(header, nginxDumpHeader)
		file, suffix := strings.CutSuffix(file, ":")
		if !ok || !prefix || !suffix || !filepath.IsAbs(file) || !utf8.ValidString(file) ||
			strings.IndexFunc(file, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return errors.New("cannot identify Nginx configuration file")
		}
		dump = ""
		offset := 0
		for line := range strings.Lines(body) {
			if strings.HasPrefix(line, nginxDumpHeader+"/") && strings.HasSuffix(line, ":\n") {
				body, dump = body[:offset], body[offset:]
				break
			}
			offset += len(line)
		}
		// Even an empty file gets an extra newline from nginx -T.
		if !strings.HasSuffix(body, "\n") {
			return errors.New("incomplete Nginx configuration dump")
		}
		line, err := nginx8443Line(body)
		if err != nil {
			return err
		}
		if line != 0 {
			return fmt.Errorf("Nginx port 8443 conflict in %s:%d", file, line)
		}
	}
	return nil
}
