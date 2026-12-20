package siterecovery

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var siteName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)

func RepairSite(ctx context.Context, slug string) error {
	if !siteName.MatchString(slug) {
		return errors.New("invalid site name")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-", "--site", slug)
	cmd.Stdin = strings.NewReader(helper)
	cmd.WaitDelay = time.Second
	if e := cmd.Run(); e != nil {
		return errors.New("could not reconcile Nginx worker access for the selected site")
	}
	return nil
}
