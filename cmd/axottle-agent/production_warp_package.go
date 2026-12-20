package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// The repository key from https://pkg.cloudflareclient.com/pubkey.gpg.
// Fingerprint C068 A2B5 7717 7519 3CBE 1F2F 6E2D D217 4FA1 C3BA.
// Key replacement is a reviewed source change, not a network lookup by root.
//
//go:embed cloudflare-archive-key.asc
var cloudflareArchiveKey []byte

func warpSuite(data []byte) (string, error) {
	fields := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			fields[k] = strings.Trim(v, "\"'")
		}
	}
	id := strings.ToLower(fields["ID"])
	suite := strings.ToLower(fields["VERSION_CODENAME"])
	switch id + "/" + suite {
	case "debian/bookworm", "debian/trixie", "ubuntu/jammy", "ubuntu/noble", "ubuntu/resolute":
		return suite, nil
	}
	return "", errors.New("Cloudflare proxy installation requires a supported Debian or Ubuntu release")
}

func warpApt(ctx context.Context, dir string, args ...string) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/apt-get", append([]string{"-o", "DPkg::Lock::Timeout=180", "-o", "Acquire::Retries=3", "-o", "Acquire::AllowInsecureRepositories=false", "-o", "APT::Get::AllowUnauthenticated=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"}
	cmd.WaitDelay = 2 * time.Second
	return cmd.Run()
}

func installWarpPackage(ctx context.Context) error {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") || os.Geteuid() != 0 {
		return errors.New("Cloudflare package installation requires Linux amd64 or arm64 and root")
	}
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return errors.New("cannot identify this Linux release")
	}
	suite, err := warpSuite(data)
	if err != nil {
		return err
	}
	// A package post-install script may start the service. Refuse to start a
	// previous enrollment whose effective routing mode we cannot inspect.
	for _, path := range []string{"/var/lib/cloudflare-warp/reg.json", "/var/lib/cloudflare-warp/mdm.xml", "/var/lib/cloudflare-warp/settings.json", "/var/lib/cloudflare-warp/consumer-settings.json"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("previous WARP settings exist without the CLI; restore the enrolled package first")
		}
	}
	dir, err := os.MkdirTemp("/var/tmp", "axottle-warp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	// APT's _apt account must be able to traverse the directory and read the public key.
	if err = os.Chmod(dir, 0755); err != nil {
		return err
	}
	key := filepath.Join(dir, "cloudflare.asc")
	list := filepath.Join(dir, "cloudflare.list")
	lists := filepath.Join(dir, "lists")
	for path, content := range map[string][]byte{key: cloudflareArchiveKey, list: []byte(fmt.Sprintf("deb [signed-by=%s] https://pkg.cloudflareclient.com/ %s main\n", key, suite))} {
		if err = os.WriteFile(path, content, 0644); err != nil {
			return err
		}
		// The Agent may run under a private systemd UMask.
		if err = os.Chmod(path, 0644); err != nil {
			return err
		}
	}
	if err = os.Mkdir(lists, 0755); err != nil {
		return err
	}
	if err = warpApt(ctx, dir, "update"); err != nil {
		if retryErr := warpApt(ctx, dir, "-o", "Acquire::ForceIPv4=true", "update"); retryErr != nil {
			return errors.New("could not update the operating system package indexes")
		}
	}
	if err = warpApt(ctx, dir, "-y", "--no-install-recommends", "--no-remove", "install", "ca-certificates", "curl"); err != nil {
		return errors.New("could not install HTTPS dependencies from the operating system repository")
	}
	source := []string{"-o", "Dir::Etc::sourcelist=" + list, "-o", "Dir::Etc::sourceparts=-", "-o", "Dir::State::lists=" + lists}
	if err = warpApt(ctx, dir, append(source, "update", "--error-on=any")...); err != nil {
		return errors.New("could not authenticate the Cloudflare APT index for this release")
	}
	pkgPattern := "cloudflare-warp_*.deb"
	if err = warpApt(ctx, dir, append(source, "download", "cloudflare-warp")...); err != nil {
		pkgPattern = "cloudflare-mesh_*.deb"
		if err2 := warpApt(ctx, dir, append(source, "download", "cloudflare-mesh")...); err2 != nil {
			return errors.New("could not download the signed-index Cloudflare WARP package")
		}
	}
	files, err := filepath.Glob(filepath.Join(dir, pkgPattern))
	if err != nil || len(files) != 1 {
		return errors.New("expected exactly one downloaded Cloudflare package")
	}
	if err = warpApt(ctx, dir, "-y", "--no-install-recommends", "--no-remove", "install", files[0]); err != nil {
		return errors.New("Cloudflare package installation failed; see the local APT history")
	}
	return nil
}
