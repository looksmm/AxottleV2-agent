package main

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/looksmm/AxottleV2-agent/internal/remnabackup"
	"path/filepath"
	"time"
)

func certMountInDocker(ctx context.Context) (bool, error) {
	raw, e := nodeDocker(ctx, "inspect", "--format", `{{range .Mounts}}{{if eq .Destination "/etc/letsencrypt"}}{{println .Type .Source .RW}}{{end}}{{end}}`, "remnanode")
	if e != nil {
		return false, e
	}
	switch raw {
	case "":
		return false, nil
	case "bind /etc/letsencrypt false":
		return true, nil
	default:
		return false, errors.New("сертификаты контейнера смонтированы из другого каталога или с правом записи")
	}
}
func ensureRemnaTLSMount(ctx context.Context, p nativePolicy, raw json.RawMessage) (any, error) {
	var q struct {
		Directory string `json:"project_dir"`
		Inspect   bool   `json:"inspect_only"`
		Reason    string
	}
	if e := strictTask(raw, &q); e != nil {
		return nil, e
	}
	if !p.nodeServices || p.ReceiptDir == "" || q.Directory != "" && q.Directory != nodeProject {
		return nil, errors.New("неизвестный Compose-проект ноды")
	}
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	path := filepath.Join(nodeProject, remnaComposeName)
	id, digest, fp, port, e := nodeIdentity(ctx, path)
	if e != nil {
		return nil, e
	}
	mounted, e := certMountInDocker(ctx)
	if e != nil {
		return nil, e
	}
	r := map[string]any{"project_dir": nodeProject, "compose_file": path, "container_id": id[:12], "container_up": true, "changed": false, "mounted": mounted}
	if q.Inspect {
		return r, nil
	}
	if e = trustedSiteDir("/etc/letsencrypt"); e != nil {
		return nil, errors.New("защищённый каталог сертификатов /etc/letsencrypt отсутствует или недоступен")
	}
	// Compose must recreate the same image even if a mutable tag was pulled
	// by another service since this container started.
	current, _, _, e := remnabackup.NodeImage(path, "remnawave/node@"+digest, false, "")
	if e != nil {
		return nil, e
	}
	local, e := repoDigest(ctx, current)
	if e != nil || local != digest {
		return nil, errors.New("текущий тег Compose уже указывает на другой образ ноды")
	}
	changed, revert, e := remnabackup.NodeTLSVolume(path)
	if e != nil {
		return nil, e
	}
	if mounted {
		r["changed"] = changed
		return r, nil
	}
	restart := func(ctx context.Context) error {
		_, e := nodeDocker(ctx, "compose", "--project-directory", nodeProject, "-f", path, "up", "-d", "--no-deps", "--pull", "never", "remnanode")
		if e != nil {
			return e
		}
		original := nodeUpdateResult{Identity: fp, Port: port}
		if e = verifyNodeUpdate(ctx, path, &original, digest); e == nil {
			r["container_id"] = original.Container[:12]
		}
		return e
	}
	e = restart(ctx)
	if e == nil {
		mounted, e = certMountInDocker(ctx)
		if e == nil && !mounted {
			e = errors.New("Docker не подтвердил том сертификатов")
		}
	}
	if e != nil {
		if changed {
			if rollbackErr := revert(); rollbackErr != nil {
				return nil, errors.Join(e, rollbackErr)
			}
			recovery, done := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
			defer done()
			return nil, errors.Join(e, restart(recovery))
		}
		return nil, e
	}
	r["changed"], r["mounted"] = true, true
	return r, nil
}
