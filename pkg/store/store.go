// Package store keeps issued certificates on the local disk, together with the list of
// targets the certificate is not delivered to yet, and guards the storage with a file lock.
//
// Layout: <dir>/certs/<name>/{fullchain.pem, chain.pem, key.pem, meta.json}. meta.json is
// written last and carries the leaf fingerprint, so a crash in the middle of Save is detected
// on Load as an inconsistent entry instead of serving a mismatched cert and key.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/sanekmihailow/proberotator/pkg/bundle"
)

// ErrNotFound is returned by Load when nothing was issued for the name yet.
var ErrNotFound = errors.New("certificate not found in store")

// ErrLocked is returned by Lock when another process holds the storage.
var ErrLocked = errors.New("storage is locked by another proberotator process")

const (
	fileFullchain = "fullchain.pem"
	fileChain     = "chain.pem"
	fileKey       = "key.pem"
	fileMeta      = "meta.json"
)

// Meta describes a stored certificate.
type Meta struct {
	Domains     []string  `json:"domains"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"`
	IssuedAt    time.Time `json:"issued_at"`
	Pending     []string  `json:"pending,omitempty"` // ids of targets the certificate is not deployed to yet
}

// Store is a certificate storage in a directory.
type Store struct {
	dir  string
	lock *os.File
}

// New makes the storage directory if needed and returns the store.
func New(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		return nil, fmt.Errorf("failed to make storage dir: %w", err)
	}
	return &Store{dir: dir}, nil
}

// Dir returns the storage directory.
func (s *Store) Dir() string { return s.dir }

// Lock takes an exclusive lock on the storage, so run and daemon never work at the same time.
// It fails right away with ErrLocked if another process holds the lock.
func (s *Store) Lock() error {
	f, err := os.OpenFile(filepath.Join(s.dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // path inside storage
	if err != nil {
		return fmt.Errorf("failed to open lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // fd fits int
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return ErrLocked
		}
		return fmt.Errorf("failed to lock storage: %w", err)
	}
	s.lock = f
	return nil
}

// Unlock releases the lock taken by Lock.
func (s *Store) Unlock() error {
	if s.lock == nil {
		return nil
	}
	err := errors.Join(syscall.Flock(int(s.lock.Fd()), syscall.LOCK_UN), s.lock.Close()) //nolint:gosec // fd fits int
	s.lock = nil
	return err
}

// Save stores a freshly issued bundle and marks it pending for the given targets.
func (s *Store) Save(b bundle.Bundle, issuedAt time.Time, pending []string) error {
	dir, err := s.certDir(b.Name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to make dir for %s: %w", b.Name, err)
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{name: fileKey, data: b.Key, mode: 0o600},
		{name: fileChain, data: b.Issuer, mode: 0o644},
		{name: fileFullchain, data: b.Cert, mode: 0o644},
	}
	for _, f := range files {
		if err := writeAtomic(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	meta := Meta{Domains: b.Domains, NotAfter: b.NotAfter, Fingerprint: b.Fingerprint, IssuedAt: issuedAt.UTC(), Pending: pending}
	return s.writeMeta(dir, meta)
}

// Load returns the stored bundle and its meta, or ErrNotFound.
func (s *Store) Load(name string) (bundle.Bundle, Meta, error) {
	dir, err := s.certDir(name)
	if err != nil {
		return bundle.Bundle{}, Meta{}, err
	}
	meta, err := readMeta(dir)
	if err != nil {
		return bundle.Bundle{}, Meta{}, err
	}
	read := func(file string) ([]byte, error) {
		data, err := os.ReadFile(filepath.Join(dir, file)) //nolint:gosec // path inside storage
		if err != nil {
			return nil, fmt.Errorf("failed to read %s of %s: %w", file, name, err)
		}
		return data, nil
	}
	cert, err := read(fileFullchain)
	if err != nil {
		return bundle.Bundle{}, Meta{}, err
	}
	key, err := read(fileKey)
	if err != nil {
		return bundle.Bundle{}, Meta{}, err
	}
	issuer, err := read(fileChain)
	if err != nil {
		return bundle.Bundle{}, Meta{}, err
	}
	b, err := bundle.New(name, meta.Domains, cert, key, issuer)
	if err != nil {
		return bundle.Bundle{}, Meta{}, fmt.Errorf("broken certificate %s in store: %w", name, err)
	}
	if b.Fingerprint != meta.Fingerprint {
		return bundle.Bundle{}, Meta{}, fmt.Errorf("inconsistent store entry %s: fingerprint %s, meta says %s",
			name, b.Fingerprint, meta.Fingerprint)
	}
	return b, meta, nil
}

// SetPending replaces the list of targets the stored certificate is not deployed to yet.
func (s *Store) SetPending(name string, pending []string) error {
	dir, err := s.certDir(name)
	if err != nil {
		return err
	}
	meta, err := readMeta(dir)
	if err != nil {
		return err
	}
	meta.Pending = slices.Clone(pending)
	return s.writeMeta(dir, meta)
}

// certDir returns the directory of a certificate, refusing names that escape the storage.
func (s *Store) certDir(name string) (string, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return "", fmt.Errorf("invalid certificate name %q", name)
	}
	return filepath.Join(s.dir, "certs", name), nil
}

func (s *Store) writeMeta(dir string, meta Meta) error {
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode meta: %w", err)
	}
	return writeAtomic(filepath.Join(dir, fileMeta), data, 0o600)
}

func readMeta(dir string) (Meta, error) {
	data, err := os.ReadFile(filepath.Join(dir, fileMeta)) //nolint:gosec // path inside storage
	if errors.Is(err, os.ErrNotExist) {
		return Meta{}, ErrNotFound
	}
	if err != nil {
		return Meta{}, fmt.Errorf("failed to read meta: %w", err)
	}
	var meta Meta
	if err := json.Unmarshal(data, &meta); err != nil {
		return Meta{}, fmt.Errorf("failed to decode meta %s: %w", dir, err)
	}
	return meta, nil
}

// writeAtomic writes data to a temp file in the same dir, syncs it and renames it over path.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("failed to create temp file for %s: %w", path, err)
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after a successful rename
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to chmod %s: %w", tmp.Name(), err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write %s: %w", tmp.Name(), err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to sync %s: %w", tmp.Name(), err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close %s: %w", tmp.Name(), err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("failed to rename %s: %w", path, err)
	}
	return nil
}
