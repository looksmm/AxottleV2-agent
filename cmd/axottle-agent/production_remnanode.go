package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const nodeProject = "/opt/remnanode"
const remnaComposeName = "docker-compose.yml"

var safeNodeSecret = regexp.MustCompile(`^[a-zA-Z0-9._+/=:-]+$`)

type installRemnaRequest struct {
	Port      uint16    `json:"node_port"`
	Secret    string    `json:"secret_key"`
	Directory string    `json:"project_dir"`
	Geo       []geoFile `json:"custom_geo_files,omitempty"`
}
type remnaNodeResult struct {
	Directory       string `json:"project_dir"`
	ID              string `json:"container_id"`
	Up              bool   `json:"container_up"`
	DockerInstalled bool   `json:"docker_installed"`
	QoS             bool   `json:"qos_deps_ready"`
}

func nodeDocker(ctx context.Context, args ...string) (string, error) {
	path, e := exec.LookPath("docker")
	if e != nil {
		return "", errors.New("Docker CLI не установлен")
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	cmd.Env = []string{"LC_ALL=C", "HOME=/root", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "DOCKER_HOST=unix:///var/run/docker.sock"}
	var out aptDiagnostics
	cmd.Stdout = &out
	// Raw stderr from Docker/Compose can include credentials. Never forward it.
	if e = cmd.Run(); e != nil {
		return "", fmt.Errorf("docker %s: %w", args[0], e)
	}
	return strings.TrimSpace(string(out.tail)), nil
}
func ensureNodeCompose(ctx context.Context) (bool, error) {
	installed := false
	refreshed := false
	if _, e := exec.LookPath("docker"); e != nil {
		if e = nodePackageSupport(); e != nil {
			return false, e
		}
		if _, refreshed, e = systemPackages().ensure(ctx, "docker.io"); e != nil {
			return false, e
		}
		installed = true
		if _, e = exec.LookPath("docker"); e != nil {
			if e = runNodeAPT(ctx, "-y", "--no-install-recommends", "--no-remove", "install", "docker-cli"); e != nil {
				return true, e
			}
		}
	}
	if _, e := nodeDocker(ctx, "compose", "version"); e != nil {
		if e = nodePackageSupport(); e != nil {
			return installed, e
		}
		// A fresh docker.io install already refreshed the package index.
		if !refreshed {
			if e = runNodeAPT(ctx, "update"); e != nil {
				if retryErr := runNodeAPT(ctx, "-o", "Acquire::ForceIPv4=true", "update"); retryErr != nil {
					return installed, e
				}
			}
		}
		distro := kernelText("/usr/lib/os-release")
		pkg := "docker-compose-v2"
		for l := range strings.SplitSeq(distro, "\n") {
			if strings.Trim(l, " \"") == "ID=debian" {
				pkg = "docker-compose"
			}
		}
		if e = runNodeAPT(ctx, "-y", "--no-install-recommends", "--no-remove", "install", pkg); e != nil {
			return installed, e
		}
		if _, e = nodeDocker(ctx, "compose", "version"); e != nil {
			return installed, e
		}
	}
	if _, e := nodeDocker(ctx, "info", "--format", "{{.ServerVersion}}"); e != nil {
		if !installed {
			return false, errors.New("демон Docker недоступен")
		}
		if _, e = runSystemctl(ctx, "start", "--", "docker.service"); e != nil {
			return true, e
		}
		if _, e = nodeDocker(ctx, "info", "--format", "{{.ServerVersion}}"); e != nil {
			return true, e
		}
	}
	return installed, nil
}

func nodeComposeBody(q installRemnaRequest) (string, error) {
	var b strings.Builder
	b.WriteString("# Managed by looksmm Axottle Agent\nservices:\n  remnanode:\n    container_name: remnanode\n    hostname: remnanode\n    image: remnawave/node:latest\n    restart: always\n    network_mode: host\n    cap_add: [NET_ADMIN]\n    env_file: [.env]\n    logging:\n      options:\n        max-size: 10m\n        max-file: '3'\n")
	if len(q.Geo) > 64 {
		return "", errors.New("слишком много файлов GeoData")
	}
	seen := map[string]bool{}
	certDir, e := os.Stat("/etc/letsencrypt")
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	certs := e == nil && certDir.IsDir()
	if len(q.Geo) > 0 || certs {
		b.WriteString("    volumes:\n")
		if certs {
			b.WriteString("      - '/etc/letsencrypt:/etc/letsencrypt:ro'\n")
		}
	}
	for _, f := range q.Geo {
		if !geoName.MatchString(f.Name) || seen[f.Name] {
			return "", errors.New("недопустимое или повторяющееся имя GeoData")
		}
		seen[f.Name] = true
		fmt.Fprintf(&b, "      - './geo/%s:/usr/local/share/xray/%s:ro'\n", f.Name, f.Name)
	}
	return b.String(), nil
}
func installRemnaNode(ctx context.Context, p nativePolicy, t productionTask) (remnaNodeResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Minute)
	defer cancel()
	r := remnaNodeResult{Directory: nodeProject}
	var q installRemnaRequest
	if e := strictTask(t.Payload, &q); e != nil {
		return r, e
	}
	if !p.manageNodePackages || p.agentID == "" || p.ReceiptDir == "" {
		return r, errors.New("установка требует регистрации ноды")
	}
	if q.Directory != "" && q.Directory != nodeProject || q.Port == 0 || len(q.Secret) < 12 || len(q.Secret) > 16384 || !safeNodeSecret.MatchString(q.Secret) {
		return r, errors.New("проверьте порт, ключ ноды и каталог /opt/remnanode")
	}
	compose, e := nodeComposeBody(q)
	if e != nil {
		return r, e
	}
	if e = ensureSiteDir(nodeProject, 0750); e != nil {
		return r, e
	}
	lock, e := lockServiceChanges(p.ReceiptDir)
	if e != nil {
		return r, e
	}
	defer lock.Close()
	path := filepath.Join(nodeProject, remnaComposeName)
	env := filepath.Join(nodeProject, ".env")
	wantedEnv := "NODE_PORT=" + strconv.Itoa(int(q.Port)) + "\nSECRET_KEY=" + q.Secret + "\n"
	existing, e := existingRemnaFiles(nodeProject, q, compose, t.ResumeInstall)
	if e != nil {
		return r, e
	}
	for _, f := range q.Geo {
		if p.Geo == nil || p.Geo.dir() != defaultGeoDir || f.URL == "" || p.Geo.Sources[f.Name] != f.URL {
			return r, errors.New("источник GeoData отсутствует в локальной политике ноды")
		}
	}
	if len(q.Geo) > 0 {
		raw, _ := json.Marshal(map[string]any{"files": q.Geo})
		result, e := nativeGeo(ctx, productionTask{ID: t.ID, Kind: "geo.sync", Payload: raw}, p.Geo, geoHTTPClient())
		if e != nil {
			return r, e
		}
		synced, ok := result.(geoResult[geoWrite])
		if !ok || len(synced.Files) != len(q.Geo) {
			return r, errors.New("GeoData не установлены")
		}
		for _, f := range synced.Files {
			if f.Error != "" || f.Status == "failed" {
				return r, fmt.Errorf("GeoData %s: %s", f.Name, f.Error)
			}
		}
	}
	packageCtx, stopPackages := context.WithTimeout(ctx, 13*time.Minute)
	r.DockerInstalled, e = ensureNodeCompose(packageCtx)
	stopPackages()
	if e != nil {
		return r, e
	}
	names, e := nodeDocker(ctx, "ps", "-a", "--filter", "name=^/remnanode$", "--format", "{{.Names}}")
	if e != nil {
		return r, e
	}
	if names != "" && t.ResumeInstall {
		return r, errors.New("remnanode container already exists")
	}
	if names != "" {
		owner, e := nodeDocker(ctx, "inspect", "--format", `{{index .Config.Labels "com.docker.compose.project.working_dir"}}`, "remnanode")
		if e != nil || owner != nodeProject {
			return r, errors.New("имя remnanode принадлежит другому контейнеру")
		}
	}
	// Keep package downloads and image transfer on separate deadlines. Pull
	// before creating any files, so an interrupted download leaves no new secret.
	const image = "remnawave/node:latest"
	if _, err := nodeDocker(ctx, "image", "inspect", "--format", "{{.Id}}", image); err != nil {
		pull, stop := context.WithTimeout(ctx, 30*time.Minute)
		_, err = nodeDocker(pull, "pull", image)
		expired := pull.Err() != nil
		stop()
		if err != nil {
			if expired {
				return r, errors.New("remnanode image timeout")
			}
			return r, errors.New("remnanode image unavailable")
		}
	}
	// Recheck local state after the potentially long pull.
	if current, err := existingRemnaFiles(nodeProject, q, compose, t.ResumeInstall); err != nil || current != existing {
		return r, errNodeFiles
	}
	if t.ResumeInstall {
		current, err := nodeDocker(ctx, "ps", "-a", "--filter", "name=^/remnanode$", "--format", "{{.Names}}")
		if err != nil {
			return r, err
		}
		if current != "" {
			return r, errors.New("remnanode container already exists")
		}
	}
	if !existing {
		if e = replaceNodeFile(env, []byte(wantedEnv), 0600); e != nil {
			return r, e
		}
		if e = replaceNodeFile(path, []byte(compose), 0640); e != nil {
			return r, e
		}
	}
	prefix := []string{"compose", "--project-directory", nodeProject, "-f", path}
	if _, e = nodeDocker(ctx, append(prefix, "config", "--quiet")...); e != nil {
		return r, e
	}
	if _, e = nodeDocker(ctx, append(prefix, "up", "-d", "--no-deps", "--pull", "never", "remnanode")...); e != nil {
		return r, e
	}
	status, e := nodeDocker(ctx, "inspect", "--format", "{{.Id}} {{.State.Running}}", "remnanode")
	f := strings.Fields(status)
	if e != nil || len(f) != 2 || len(f[0]) != 64 || f[1] != "true" {
		return r, errors.New("Docker не подтвердил запуск remnanode")
	}
	r.ID, r.Up = f[0], true
	_, tc := exec.LookPath("tc")
	_, nft := exec.LookPath("nft")
	_, ct := exec.LookPath("conntrack")
	r.QoS = tc == nil && nft == nil && ct == nil
	return r, nil
}
