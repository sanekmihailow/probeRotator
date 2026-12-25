package integration

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	log "github.com/go-pkgz/lgr"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
	"github.com/sanekmihailow/proberotator/pkg/executor"
)

// FileOptions describes where a service reads pem files from and how to check and reload it.
// Used by nginx, apache, caddy, traefik, tomcat and docker; they differ only in defaults.
type FileOptions struct {
	CertPath  string `yaml:"cert_path"`  // full chain pem: leaf, then intermediates
	KeyPath   string `yaml:"key_path"`   // private key pem
	ChainPath string `yaml:"chain_path"` // intermediates only, optional, e.g. SSLCertificateChainFile of apache < 2.4.8
	Owner     string `yaml:"owner"`      // "user" or "user:group" for installed files, optional
	CertMode  string `yaml:"cert_mode"`  // octal mode of cert_path and chain_path, 0644 by default
	KeyMode   string `yaml:"key_mode"`   // octal mode of every file with the private key, 0600 by default
	Sudo      bool   `yaml:"sudo"`       // wrap privileged commands into "sudo -n"
	TestCmd   string `yaml:"test_cmd"`   // config check before reload, the integration's default when empty, "-" skips it
	ReloadCmd string `yaml:"reload_cmd"` // reload or restart, the integration's default when empty, "-" skips it
}

// DockerOptions installs files into a host dir mounted into a container and restarts it.
type DockerOptions struct {
	FileOptions `yaml:",inline"`
	Container   string `yaml:"container"` // container to restart, unless reload_cmd is set
}

// fileDefaults are the default commands of a file based integration.
type fileDefaults struct {
	test, reload string
}

var filePresets = map[string]fileDefaults{
	"nginx":   {test: "nginx -t", reload: "systemctl reload nginx"},
	"apache":  {test: "apachectl configtest", reload: "systemctl reload apache2"},
	"caddy":   {reload: "systemctl reload caddy"},
	"traefik": {}, // the file provider watches the files, nothing to run
	"tomcat":  {reload: "systemctl restart tomcat"},
	"haproxy": {test: "haproxy -c -f /etc/haproxy/haproxy.cfg", reload: "systemctl reload haproxy"},
	"docker":  {},
}

// skipCmd in test_cmd or reload_cmd turns the default command off.
const skipCmd = "-"

// default modes of installed files
const (
	defaultCertMode = "0644"
	defaultKeyMode  = "0600"
)

var modeRe = regexp.MustCompile(`^[0-7]{3,4}$`)

// Files installs pem files, and for tomcat optionally a java keystore, for a service.
type Files struct {
	kind         string
	opts         FileOptions
	keystore     *keystoreSpec // tomcat only, nil when no keystore is configured
	keystorePath string
	combinedPath string // haproxy only: full chain and private key in one file
}

// newFiles validates options and fills the defaults of the integration kind.
func newFiles(kind string, opts FileOptions) (*Files, error) {
	def, ok := filePresets[kind]
	if !ok {
		return nil, fmt.Errorf("unknown file integration %q", kind)
	}
	if err := checkPEMPaths(kind, opts); err != nil {
		return nil, err
	}
	if err := opts.setModes(kind); err != nil {
		return nil, err
	}
	opts.TestCmd = withDefault(opts.TestCmd, def.test)
	opts.ReloadCmd = withDefault(opts.ReloadCmd, def.reload)
	return &Files{kind: kind, opts: opts}, nil
}

func checkPEMPaths(kind string, opts FileOptions) error {
	if !path.IsAbs(opts.CertPath) || !path.IsAbs(opts.KeyPath) {
		return fmt.Errorf("%s: cert_path and key_path must be absolute paths", kind)
	}
	if opts.ChainPath != "" && !path.IsAbs(opts.ChainPath) {
		return fmt.Errorf("%s: chain_path must be an absolute path", kind)
	}
	if opts.CertPath == opts.KeyPath || (opts.ChainPath != "" && (opts.ChainPath == opts.CertPath || opts.ChainPath == opts.KeyPath)) {
		return fmt.Errorf("%s: cert_path, key_path and chain_path must differ", kind)
	}
	return nil
}

// setModes fills the default file modes and checks the configured ones.
func (o *FileOptions) setModes(kind string) error {
	if o.CertMode == "" {
		o.CertMode = defaultCertMode
	}
	if o.KeyMode == "" {
		o.KeyMode = defaultKeyMode
	}
	if !modeRe.MatchString(o.CertMode) {
		return fmt.Errorf("%s: cert_mode %q is not an octal file mode like 0644", kind, o.CertMode)
	}
	if !modeRe.MatchString(o.KeyMode) {
		return fmt.Errorf("%s: key_mode %q is not an octal file mode like 0640", kind, o.KeyMode)
	}
	return nil
}

// keyIsPublic reports whether key_mode gives users other than the owner and the group any access.
func (o *FileOptions) keyIsPublic() bool {
	mode, err := strconv.ParseUint(o.KeyMode, 8, 32)
	return err == nil && mode&0o007 != 0
}

// NewNginx makes the nginx integration.
func NewNginx(opts FileOptions) (*Files, error) { return newFiles("nginx", opts) }

// NewDocker makes the docker integration: files go to a host dir mounted into the container,
// the container is restarted unless reload_cmd says otherwise.
func NewDocker(opts DockerOptions) (*Files, error) {
	if opts.ReloadCmd == "" {
		if opts.Container == "" {
			return nil, errors.New("docker: container or reload_cmd is required")
		}
		opts.ReloadCmd = "docker restart " + executor.Quote(opts.Container)
	}
	return newFiles("docker", opts.FileOptions)
}

func withDefault(cmd, def string) string {
	switch cmd {
	case "":
		return def
	case skipCmd:
		return ""
	}
	return cmd
}

// installFile is one file of the bundle on its way to the host.
type installFile struct {
	dst    string // live path used by the service
	staged string // temp path written as the connecting user
	data   []byte
	mode   string
}

// Deploy installs the bundle with a backup, runs the config test, rolls back on failure and
// reloads the service on success. If the same certificate is already in place, it only repeats
// a reload that failed before, or does nothing.
func (f *Files) Deploy(ctx context.Context, ex Executor, b bundle.Bundle) (bool, error) {
	if f.isCurrent(ctx, ex, b) {
		return f.finishReload(ctx, ex, b)
	}
	var keystoreData []byte
	if f.keystore != nil {
		data, err := f.encodeKeystore(ctx, ex, b)
		if err != nil {
			return false, fmt.Errorf("%s: %w", f.kind, err)
		}
		keystoreData = data
	}

	tmp, err := ex.Run(ctx, "mktemp -d /tmp/proberotator.XXXXXX")
	if err != nil {
		return false, fmt.Errorf("failed to create staging dir: %w", err)
	}
	tmp = strings.TrimSpace(tmp)
	defer func() {
		if _, rmErr := ex.Run(context.WithoutCancel(ctx), "rm -rf "+executor.Quote(tmp)); rmErr != nil {
			log.Printf("[WARN] %s: failed to remove staging dir %s: %v", f.kind, tmp, rmErr)
		}
	}()

	var files []installFile
	if f.opts.CertPath != "" {
		files = append(files,
			installFile{dst: f.opts.CertPath, staged: tmp + "/cert.pem", data: b.Cert, mode: f.opts.CertMode},
			installFile{dst: f.opts.KeyPath, staged: tmp + "/key.pem", data: b.Key, mode: f.opts.KeyMode})
	}
	if f.opts.ChainPath != "" {
		files = append(files, installFile{dst: f.opts.ChainPath, staged: tmp + "/chain.pem", data: b.Issuer, mode: f.opts.CertMode})
	}
	if f.keystore != nil {
		files = append(files, installFile{dst: f.keystorePath, staged: tmp + "/keystore", data: keystoreData, mode: f.opts.KeyMode})
	}
	if f.combinedPath != "" {
		files = append(files, installFile{dst: f.combinedPath, staged: tmp + "/combined.pem", data: combinedPEM(b), mode: f.opts.KeyMode})
	}
	if f.opts.keyIsPublic() {
		log.Printf("[WARN] %s: key_mode %s lets every user on the host access the private key", f.kind, f.opts.KeyMode)
	}
	if err := f.stage(ctx, ex, files); err != nil {
		return false, err
	}
	if err := f.markReload(ctx, ex); err != nil {
		return false, err
	}
	hadBackup, err := f.swap(ctx, ex, files)
	if err != nil {
		return false, err
	}
	if f.opts.TestCmd != "" {
		if _, err := f.run(ctx, ex, f.opts.TestCmd); err != nil {
			f.rollback(ctx, ex, hadBackup)
			return false, fmt.Errorf("%s config test failed, rolled back: %w", f.kind, err)
		}
	}
	if err := f.reload(ctx, ex); err != nil {
		return false, err
	}
	dsts := make([]string, 0, len(files))
	for _, file := range files {
		dsts = append(dsts, file.dst)
	}
	log.Printf("[INFO] %s: installed %s (fingerprint %s, valid until %s)",
		f.kind, strings.Join(dsts, ", "), short(b.Fingerprint), b.NotAfter.Format("2006-01-02"))
	return true, nil
}

// finishReload repeats the config test and the reload when the certificate is in place, but the
// service was not reloaded after the install. changed is true when the service was reloaded now.
func (f *Files) finishReload(ctx context.Context, ex Executor, b bundle.Bundle) (changed bool, err error) {
	if f.opts.ReloadCmd == "" {
		log.Printf("[DEBUG] %s: already has fingerprint %s", f.kind, short(b.Fingerprint))
		return false, nil
	}
	out, err := f.run(ctx, ex, "if [ -f "+executor.Quote(f.reloadMarker())+" ]; then echo pending; fi")
	if err != nil {
		return false, fmt.Errorf("failed to check for a pending reload of %s: %w", f.kind, err)
	}
	if !strings.Contains(out, "pending") {
		log.Printf("[DEBUG] %s: already has fingerprint %s", f.kind, short(b.Fingerprint))
		return false, nil
	}
	log.Printf("[INFO] %s: fingerprint %s is installed, but the service was not reloaded, reloading", f.kind, short(b.Fingerprint))
	if f.opts.TestCmd != "" {
		if _, err := f.run(ctx, ex, f.opts.TestCmd); err != nil {
			return false, fmt.Errorf("%s config test failed, reload is still pending: %w", f.kind, err)
		}
	}
	if err := f.reload(ctx, ex); err != nil {
		return false, err
	}
	return true, nil
}

// reload runs the reload command and clears the marker of a pending reload on success.
func (f *Files) reload(ctx context.Context, ex Executor) error {
	if f.opts.ReloadCmd == "" {
		return nil
	}
	if _, err := f.run(ctx, ex, f.opts.ReloadCmd); err != nil {
		return fmt.Errorf("failed to reload %s, will retry on the next deploy: %w", f.kind, err)
	}
	f.unmarkReload(ctx, ex)
	return nil
}

// reloadMarker is an empty file next to the installed ones, it exists while the service has not
// been reloaded with them. The name starts with a dot: haproxy loads every other file of a crt dir.
func (f *Files) reloadMarker() string {
	file := f.opts.CertPath
	if file == "" {
		file = f.combinedPath
	}
	if file == "" {
		file = f.keystorePath
	}
	return path.Join(path.Dir(file), "."+path.Base(file)+".reload-pending")
}

// markReload creates the marker before live files change, so an interrupted deploy leaves it too.
func (f *Files) markReload(ctx context.Context, ex Executor) error {
	if f.opts.ReloadCmd == "" {
		return nil
	}
	if _, err := f.run(ctx, ex, "touch "+executor.Quote(f.reloadMarker())); err != nil {
		return fmt.Errorf("failed to mark a pending reload of %s: %w", f.kind, err)
	}
	return nil
}

// unmarkReload removes the marker. A failure costs one more reload in the next cycle, so it is only logged.
func (f *Files) unmarkReload(ctx context.Context, ex Executor) {
	if f.opts.ReloadCmd == "" {
		return
	}
	if _, err := f.run(context.WithoutCancel(ctx), ex, "rm -f "+executor.Quote(f.reloadMarker())); err != nil {
		log.Printf("[WARN] %s: failed to remove %s: %v", f.kind, f.reloadMarker(), err)
	}
}

// combinedPEM is the full chain followed by the private key, the single file haproxy reads.
func combinedPEM(b bundle.Bundle) []byte {
	out := make([]byte, 0, len(b.Cert)+len(b.Key)+1)
	out = append(out, b.Cert...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, b.Key...)
}

// isCurrent reports whether every configured output, the pem cert and the keystore entry,
// already holds the certificate of the bundle.
func (f *Files) isCurrent(ctx context.Context, ex Executor, b bundle.Bundle) bool {
	if f.opts.CertPath != "" && f.fileFingerprint(ctx, ex, f.opts.CertPath, bundle.Fingerprint) != b.Fingerprint {
		return false
	}
	if f.combinedPath != "" && f.fileFingerprint(ctx, ex, f.combinedPath, bundle.Fingerprint) != b.Fingerprint {
		return false
	}
	if f.keystore == nil {
		return true
	}
	alias := f.keystore.aliasFor(b)
	parse := func(data []byte) (string, error) { return f.keystore.fingerprint(data, alias) }
	return f.fileFingerprint(ctx, ex, f.keystorePath, parse) == b.Fingerprint
}

// encodeKeystore builds the keystore file. In merge mode it starts from the keystore on the
// host, so every other entry stays; a missing file starts an empty keystore.
func (f *Files) encodeKeystore(ctx context.Context, ex Executor, b bundle.Bundle) ([]byte, error) {
	var existing []byte
	if f.keystore.mode == keystoreMerge {
		q := executor.Quote(f.keystorePath)
		out, err := f.run(ctx, ex, "if [ -f "+q+" ]; then cat "+q+"; fi")
		if err != nil {
			return nil, fmt.Errorf("failed to read keystore %s: %w", f.keystorePath, err)
		}
		existing = []byte(out)
	}
	return f.keystore.encode(b, existing)
}

// fileFingerprint reads a file on the host and extracts the certificate fingerprint from it,
// empty when the file is missing or can't be parsed.
func (f *Files) fileFingerprint(ctx context.Context, ex Executor, file string, parse func([]byte) (string, error)) string {
	data, err := f.run(ctx, ex, "cat "+executor.Quote(file))
	if err != nil {
		return ""
	}
	fp, err := parse([]byte(data))
	if err != nil {
		return ""
	}
	return fp
}

// stage writes files to the staging dir and installs them next to the live ones as *.new,
// with the final owner and mode.
func (f *Files) stage(ctx context.Context, ex Executor, files []installFile) error {
	for _, file := range files {
		if err := ex.WriteFile(ctx, file.staged, file.data, 0o600); err != nil {
			return fmt.Errorf("failed to stage %s: %w", file.dst, err)
		}
		cmd := "install -D -m " + file.mode + f.ownerArgs() + " " + executor.Quote(file.staged) + " " + executor.Quote(file.dst+".new")
		if _, err := f.run(ctx, ex, cmd); err != nil {
			return fmt.Errorf("failed to install %s: %w", file.dst, err)
		}
	}
	return nil
}

// swap backs up live files to *.bak and moves *.new into place. It returns which files had
// a backup, so rollback knows whether to restore or to remove.
func (f *Files) swap(ctx context.Context, ex Executor, files []installFile) (map[string]bool, error) {
	hadBackup := map[string]bool{}
	for _, file := range files {
		q := executor.Quote(file.dst)
		out, err := f.run(ctx, ex, "if [ -f "+q+" ]; then cp -p "+q+" "+q+".bak && echo backup; fi")
		if err != nil {
			return nil, fmt.Errorf("failed to back up %s: %w", file.dst, err)
		}
		hadBackup[file.dst] = strings.Contains(out, "backup")
	}
	for _, file := range files {
		if _, err := f.run(ctx, ex, "mv -f "+executor.Quote(file.dst+".new")+" "+executor.Quote(file.dst)); err != nil {
			f.rollback(ctx, ex, hadBackup)
			return nil, fmt.Errorf("failed to move %s into place: %w", file.dst, err)
		}
	}
	return hadBackup, nil
}

// rollback restores backed up files and removes files that did not exist before.
func (f *Files) rollback(ctx context.Context, ex Executor, hadBackup map[string]bool) {
	ctx = context.WithoutCancel(ctx)
	for dst, had := range hadBackup {
		q := executor.Quote(dst)
		cmd := "rm -f " + q
		if had {
			cmd = "mv -f " + q + ".bak " + q
		}
		if _, err := f.run(ctx, ex, cmd); err != nil {
			log.Printf("[ERROR] %s: failed to roll back %s: %v", f.kind, dst, err)
			return // keep the marker: the new file may still be live
		}
	}
	f.unmarkReload(ctx, ex)
}

// run executes cmd, through "sudo -n sh -c" when sudo is enabled.
func (f *Files) run(ctx context.Context, ex Executor, cmd string) (string, error) {
	if f.opts.Sudo {
		cmd = "sudo -n sh -c " + executor.Quote(cmd)
	}
	return ex.Run(ctx, cmd)
}

func (f *Files) ownerArgs() string {
	if f.opts.Owner == "" {
		return ""
	}
	user, group, _ := strings.Cut(f.opts.Owner, ":")
	args := " -o " + executor.Quote(user)
	if group != "" {
		args += " -g " + executor.Quote(group)
	}
	return args
}

func short(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}
