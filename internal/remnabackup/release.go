package remnabackup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type releaseRequest struct {
	Expected   string `json:"expected_from_tag"`
	Target     string `json:"target_tag"`
	Compose    string `json:"compose_file"`
	Repository string `json:"repository"`
}
type releaseResult struct {
	From       string `json:"from_tag"`
	To         string `json:"to_tag"`
	File       string `json:"compose_file"`
	RolledBack bool   `json:"rolled_back,omitempty"`
	Stage      string `json:"stage,omitempty"`
}
type releaseReceipt struct {
	Binding string
	Kind    string
	Request releaseRequest
	Result  releaseResult
}
type releaseState struct {
	ModelHash                                        string
	Binding                                          string
	UpdateID, RevertID, Phase                        string
	Update, Revert                                   releaseRequest
	Project, Service                                 string
	From, To                                         string
	BeforeImage, AfterImage, RestoreImage, OldPinned string
	OldID, NewID                                     string
	BeforeHash, AfterHash, RestoreHash               string
}

// A journal may contain the enrolled absolute path in both requests.
const maxReleaseRecord = 32 << 10

var fixedTag = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func newer(target, current string) bool {
	a, b := fixedTag.FindStringSubmatch(target), fixedTag.FindStringSubmatch(current)
	if len(a) != 4 || len(b) != 4 {
		return false
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return false
}
func sameTag(a, b string) bool { return strings.TrimPrefix(a, "v") == strings.TrimPrefix(b, "v") }

func smallDocker(ctx context.Context, args ...string) (string, error) {
	var out bytes.Buffer
	e := docker(ctx, nil, &limitedWriter{&out, 4096}, args...)
	return strings.TrimSpace(out.String()), e
}
func releaseImage(ctx context.Context, ref string) (id, pinned string, err error) {
	text, err := smallDocker(ctx, "image", "inspect", "--format", `{{.Id}} {{range .RepoDigests}}{{.}} {{end}}`, ref)
	if err != nil {
		return "", "", err
	}
	parts := strings.Fields(text)
	if len(parts) >= 2 && imageDigest.MatchString(parts[0]) {
		for _, repo := range parts[1:] {
			name, hash, ok := strings.Cut(strings.TrimPrefix(repo, "docker.io/"), "@")
			if ok && name == "remnawave/backend" && imageDigest.MatchString(hash) {
				return parts[0], name + "@" + hash, nil
			}
		}
	}
	return "", "", errors.New("cannot establish the official backend image digest")
}

func (p Policy) appInspection(ctx context.Context) (inspection, error) {
	var buf bytes.Buffer
	var items []inspection
	e := docker(ctx, nil, &limitedWriter{&buf, 2 << 20}, "inspect", "--type", "container", p.App)
	if e != nil {
		return inspection{}, e
	}
	if json.Unmarshal(buf.Bytes(), &items) != nil || len(items) != 1 || items[0].Name != "/"+p.App || !containerID.MatchString(items[0].ID) {
		return inspection{}, errors.New("cannot identify enrolled backend container")
	}
	return items[0], nil
}
func (p Policy) matchesService(a inspection, s releaseState) bool {
	l := a.Config.Labels
	const compose = "com.docker.compose.project"
	return l[compose] == s.Project && l[compose+".config_files"] == p.ReleaseCompose &&
		l[compose+".working_dir"] == filepath.Dir(p.ReleaseCompose) && l["com.docker.compose.service"] == s.Service && imageName(a.Config.Image) == "remnawave/backend"
}
func packageVersion(ctx context.Context, a inspection) (string, error) {
	ver, e := smallDocker(ctx, "exec", a.ID, "node", "-p", "require('./package.json').version")
	if e != nil || !fixedTag.MatchString(ver) {
		return "", errors.New("cannot verify the running Remnawave package version")
	}
	return ver, nil
}
func (p Policy) binding() string {
	return fingerprint([]byte(strings.Join([]string{p.App, p.Postgres, p.Database, p.User, p.ReleaseCompose}, "\x00")))
}

func (p Policy) serviceModel(ctx context.Context, s releaseState, live *inspection) (string, error) {
	var buf bytes.Buffer
	err := docker(ctx, nil, &limitedWriter{&buf, 2 << 20}, "compose", "--project-directory", filepath.Dir(p.ReleaseCompose), "-p", s.Project, "-f", p.ReleaseCompose, "config", "--format", "json", s.Service)
	if err != nil {
		return "", err
	}
	var config struct {
		Services map[string]map[string]json.RawMessage
	}
	if json.Unmarshal(buf.Bytes(), &config) != nil {
		return "", errors.New("invalid rendered Compose configuration")
	}
	service := config.Services[s.Service]
	if service == nil {
		return "", errors.New("enrolled backend service is missing from Compose")
	}
	if live != nil {
		var env map[string]*string
		if e := json.Unmarshal(service["environment"], &env); e != nil || env["DATABASE_URL"] == nil {
			return "", errors.New("cannot establish the rendered backend database target")
		}
		current := map[string]string{}
		for _, pair := range live.Config.Env {
			k, v, ok := strings.Cut(pair, "=")
			if ok {
				current[k] = v
			}
		}
		for k, v := range env {
			got, set := current[k]
			if (v == nil && set) || (v != nil && (!set || *v != got)) {
				return "", errors.New("pending Compose environment changes differ from the running backend")
			}
		}
	}
	delete(service, "image")
	raw, err := json.Marshal(service)
	if err != nil {
		return "", errors.New("cannot fingerprint rendered Compose service")
	}
	return fingerprint(raw), nil
}
func (p Policy) checkModel(ctx context.Context, s releaseState) error {
	h, err := p.serviceModel(ctx, s, nil)
	if err != nil {
		return err
	}
	if h != s.ModelHash {
		return errors.New("effective Compose service changed outside this release; review environment and overrides")
	}
	return nil
}

func (p Policy) receiptPath(id string) string {
	return filepath.Join(p.Directory, ".release-"+id+".json")
}
func (p Policy) journal() string                { return filepath.Join(p.Directory, ".remnawave-release.json") }
func (p Policy) saveState(s releaseState) error { return writeRecord(p.Directory, p.journal(), s) }

func (p *Policy) Release(ctx context.Context, id, kind string, raw []byte) (any, error) {
	if p == nil || p.ReleaseCompose == "" {
		return nil, errors.New("image updates are not enabled for this Remnawave registration")
	}
	if !taskID.MatchString(id) || (kind != "remnawave.update" && kind != "remnawave.revert") {
		return nil, errors.New("invalid Remnawave image task")
	}
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if e := p.checkDirectory(); e != nil {
		return nil, e
	}
	var a releaseRequest
	if e := decode(raw, &a); e != nil {
		return nil, e
	}
	if !fixedTag.MatchString(a.Target) || (a.Expected != "" && !fixedTag.MatchString(a.Expected)) {
		return nil, errors.New("expected a fixed Remnawave version")
	}
	if a.Compose != "" && a.Compose != p.ReleaseCompose {
		return nil, errors.New("task selects a different Compose project")
	}
	if a.Repository != "" && strings.TrimPrefix(a.Repository, "docker.io/") != "remnawave/backend" {
		return nil, errors.New("only the official Remnawave backend repository is enrolled")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	lock, e := os.OpenFile(filepath.Join(p.Directory, ".backup.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	defer lock.Close()
	if e = waitForLock(ctx, lock); e != nil {
		return nil, e
	}
	var done releaseReceipt
	if e = readSizedRecord(p.receiptPath(id), &done, maxReleaseRecord); e == nil {
		if done.Binding != p.binding() || done.Kind != kind || done.Request != a {
			return nil, errors.New("release task ID was reused with different parameters")
		}
		return done.Result, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	var s releaseState
	e = readSizedRecord(p.journal(), &s, maxReleaseRecord)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	if s.UpdateID != "" && s.Binding != p.binding() {
		return nil, errors.New("release journal belongs to another enrolled stack")
	}
	// A crash can land between the durable terminal journal and the task receipt.
	// Repair the receipt without re-applying a change that already completed.
	if (s.Phase == "active" && s.UpdateID == id) || (s.Phase == "reverted" && s.RevertID == id) {
		if e = p.keepTerminalReceipt(s); e != nil {
			return nil, e
		}
		if e = readSizedRecord(p.receiptPath(id), &done, maxReleaseRecord); e != nil {
			return nil, e
		}
		if done.Binding != p.binding() || done.Kind != kind || done.Request != a {
			return nil, errors.New("release ID does not match the recorded transition")
		}
		return done.Result, nil
	}
	var res releaseResult
	if kind == "remnawave.revert" {
		res, e = p.revert(ctx, id, a, &s)
	} else {
		res, e = p.update(ctx, id, a, &s)
	}
	if e != nil {
		return res, e
	}
	if e = writeRecord(p.Directory, p.receiptPath(id), releaseReceipt{p.binding(), kind, a, res}); e != nil {
		return res, e
	}
	return res, nil
}

func (p Policy) update(ctx context.Context, id string, a releaseRequest, s *releaseState) (releaseResult, error) {
	res := releaseResult{To: a.Target, File: p.ReleaseCompose, Stage: "swap"}
	raw, _, err := readManifest(p.ReleaseCompose)
	if err != nil {
		return res, err
	}
	samePlan := s.UpdateID == id || (s.Phase == "prepared" && s.Update == a)
	if samePlan {
		if s.Update != a {
			return res, errors.New("update ID already belongs to a different plan")
		}
		if s.Phase == "reverted" || s.Phase == "reverting" {
			return res, errors.New("this update has already entered rollback")
		}
	} else {
		if s.UpdateID != "" && s.Phase != "active" && s.Phase != "reverted" {
			return res, errors.New("previous release must be reconciled or reverted first")
		}
		if err = p.keepTerminalReceipt(*s); err != nil {
			return res, err
		}
		if _, err = p.inspect(ctx); err != nil {
			return res, err
		}
		app, err := p.appInspection(ctx)
		if err != nil {
			return res, err
		}
		next := releaseState{Binding: p.binding(), UpdateID: id, Update: a, To: a.Target, Phase: "prepared", Project: app.Config.Labels["com.docker.compose.project"], Service: app.Config.Labels["com.docker.compose.service"]}
		if !containerName.MatchString(next.Service) || !containerName.MatchString(next.Project) || !p.matchesService(app, next) {
			return res, errors.New("running backend is not from the enrolled single-file Compose project")
		}
		field, err := backendField(raw, next.Service)
		if err != nil {
			return res, err
		}
		next.ModelHash, err = p.serviceModel(ctx, next, &app)
		if err != nil {
			return res, err
		}
		next.From, err = packageVersion(ctx, app)
		if err != nil {
			return res, err
		}
		res.From = next.From
		if (a.Expected != "" && !sameTag(a.Expected, next.From)) || !newer(a.Target, next.From) {
			return res, errors.New("reviewed and running versions differ or target is not newer")
		}
		next.OldID, next.OldPinned, err = releaseImage(ctx, field.value)
		if err != nil || next.OldID != app.Image {
			return res, errors.New("enrolled Compose image does not match the running backend")
		}
		next.BeforeImage = field.value
		next.BeforeHash = fingerprint(raw)
		// Pull the new image while the original manifest and container are intact.
		res.Stage = "pull"
		res.RolledBack = true
		ref := "remnawave/backend:" + a.Target
		if err = docker(ctx, nil, nil, "pull", ref); err != nil {
			return res, err
		}
		var pinned string
		next.NewID, pinned, err = releaseImage(ctx, ref)
		if err != nil {
			return res, err
		}
		_, digest, _ := strings.Cut(pinned, "@")
		next.AfterImage = ref + "@" + digest
		next.AfterHash = fingerprint(field.replace(raw, next.AfterImage))
		if err = p.saveState(next); err != nil {
			return res, err
		}
		*s = next
	}
	res.From = s.From
	res.Stage = "swap"
	res.RolledBack = false
	if err = p.checkContainerOwner(ctx, *s); err != nil {
		return res, err
	}
	if err = p.checkModel(ctx, *s); err != nil {
		return res, err
	}
	if err = p.setImage(s.Service, s.BeforeHash, s.AfterHash, s.AfterImage); err != nil {
		return res, err
	}
	res.Stage = "recreate"
	if err = p.activate(ctx, *s, s.NewID, s.To, true); err != nil {
		return res, err
	}
	s.Phase = "active"
	return res, p.saveState(*s)
}

// A completed transition can be replayed after its result was lost. Persist the
// last terminal receipt before replacing its journal with a different task.
func (p Policy) keepTerminalReceipt(s releaseState) error {
	var done releaseReceipt
	var id string
	switch s.Phase {
	case "active":
		id = s.UpdateID
		done = releaseReceipt{p.binding(), "remnawave.update", s.Update, releaseResult{From: s.From, To: s.To, File: p.ReleaseCompose, Stage: "recreate"}}
	case "reverted":
		id = s.RevertID
		done = releaseReceipt{p.binding(), "remnawave.revert", s.Revert, releaseResult{From: s.To, To: s.From, File: p.ReleaseCompose, Stage: "revert", RolledBack: true}}
	default:
		return nil
	}
	if !taskID.MatchString(id) {
		return errors.New("invalid prior release journal")
	}
	return writeRecord(p.Directory, p.receiptPath(id), done)
}
func (p Policy) checkContainerOwner(ctx context.Context, s releaseState) error {
	peers, e := smallDocker(ctx, "container", "ls", "-a", "--filter", "label=com.docker.compose.project="+s.Project, "--filter", "label=com.docker.compose.service="+s.Service, "--format", "{{.Names}}")
	if e != nil {
		return e
	}
	if peers != "" && peers != p.App {
		return errors.New("Compose service has additional containers outside the registered backend")
	}
	name, e := smallDocker(ctx, "container", "ls", "-a", "--filter", "name=^/"+regexp.QuoteMeta(p.App)+"$", "--format", "{{.Names}}")
	if e != nil {
		return e
	}
	if name == "" {
		return nil
	} // An interrupted recreation may have removed the old container.
	app, e := p.appInspection(ctx)
	if e != nil {
		return e
	}
	if !p.matchesService(app, s) || (app.Image != s.OldID && app.Image != s.NewID) {
		return errors.New("backend container changed outside this release")
	}
	return nil
}
func (p Policy) setImage(service, previous, wantHash, newImage string) error {
	raw, _, e := readManifest(p.ReleaseCompose)
	if e != nil {
		return e
	}
	sum := fingerprint(raw)
	if sum == wantHash {
		return nil
	}
	if sum != previous {
		return errors.New("Compose file changed outside this release; review the local edit")
	}
	field, e := backendField(raw, service)
	if e != nil {
		return e
	}
	next := field.replace(raw, newImage)
	if fingerprint(next) != wantHash {
		return errors.New("Compose image change no longer matches the reviewed plan")
	}
	return replaceManifest(p.ReleaseCompose, previous, next)
}
func (p Policy) activate(ctx context.Context, s releaseState, wantID, wantTag string, wait bool) error {
	if err := p.checkModel(ctx, s); err != nil {
		return err
	}
	// A replay after a completed switch must not restart the backend again.
	ready := func() bool {
		a, e := p.appInspection(ctx)
		if e != nil || !p.matchesService(a, s) || a.Image != wantID {
			return false
		}
		if !wait {
			return a.State.Running
		}
		if !a.State.Running || (a.State.Health != nil && a.State.Health.Status != "healthy") {
			return false
		}
		v, e := packageVersion(ctx, a)
		return e == nil && sameTag(v, wantTag)
	}
	if ready() {
		return nil
	}
	args := []string{"compose", "--project-directory", filepath.Dir(p.ReleaseCompose), "-p", s.Project, "-f", p.ReleaseCompose, "up", "-d", "--no-deps", "--no-build", "--pull", "never"}
	if wait {
		args = append(args, "--wait", "--wait-timeout", "120")
	}
	args = append(args, s.Service)
	if e := docker(ctx, nil, nil, args...); e != nil {
		return e
	}
	if !ready() {
		return errors.New("running backend did not confirm the requested image or version")
	}
	return nil
}

func (p Policy) revert(ctx context.Context, id string, a releaseRequest, s *releaseState) (releaseResult, error) {
	res := releaseResult{From: s.To, To: a.Target, File: p.ReleaseCompose, Stage: "revert"}
	if s.UpdateID == "" || !sameTag(a.Target, s.From) || (a.Expected != "" && !sameTag(a.Expected, s.To)) {
		return res, errors.New("rollback target does not match the recorded previous image")
	}
	if err := p.checkContainerOwner(ctx, *s); err != nil {
		return res, err
	}
	if err := p.checkModel(ctx, *s); err != nil {
		return res, err
	}
	if s.Phase == "reverting" && s.Revert != a {
		return res, errors.New("a different rollback is in progress")
	}
	if s.Phase != "reverting" && s.Phase != "reverted" {
		if err := p.keepTerminalReceipt(*s); err != nil {
			return res, err
		}
		raw, _, err := readManifest(p.ReleaseCompose)
		if err != nil {
			return res, err
		}
		hash := fingerprint(raw)
		if hash != s.BeforeHash && hash != s.AfterHash {
			return res, errors.New("Compose changed since the update")
		}
		field, err := backendField(raw, s.Service)
		if err != nil {
			return res, err
		}
		s.RestoreImage = s.BeforeImage
		if current, _, e := releaseImage(ctx, s.BeforeImage); e != nil || current != s.OldID {
			// A mutable old tag may have moved. Recover the exact digest we recorded.
			if current, _, e = releaseImage(ctx, s.OldPinned); e != nil || current != s.OldID {
				if e = docker(ctx, nil, nil, "pull", s.OldPinned); e != nil {
					return res, e
				}
				if current, _, e = releaseImage(ctx, s.OldPinned); e != nil || current != s.OldID {
					return res, errors.New("previous backend digest could not be verified")
				}
			}
			s.RestoreImage = s.OldPinned
		}
		s.RestoreHash = fingerprint(field.replace(raw, s.RestoreImage))
		s.Phase = "reverting"
		s.RevertID = id
		s.Revert = a
		if err = p.saveState(*s); err != nil {
			return res, err
		}
	}
	raw, _, err := readManifest(p.ReleaseCompose)
	if err != nil {
		return res, err
	}
	from := s.AfterHash
	if fingerprint(raw) == s.BeforeHash {
		from = s.BeforeHash
	}
	if err = p.setImage(s.Service, from, s.RestoreHash, s.RestoreImage); err != nil {
		return res, err
	}
	// The old application can require the database that Engine restores in the
	// next task. Acknowledge the recreated image, not the database rollback.
	if err = p.activate(ctx, *s, s.OldID, s.From, false); err != nil {
		return res, err
	}
	s.Phase = "reverted"
	res.RolledBack = true
	return res, p.saveState(*s)
}
