package config

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/sanekmihailow/proberotator/pkg/integration"
)

// RemoteTarget is an agent target described on the rotator, the agent gets it over the api.
type RemoteTarget struct {
	Certificate        string `yaml:"certificate"`
	Target             string `yaml:"target"` // id of the target, for logs
	integration.Config `yaml:",inline"`
}

// EncodeTargets renders targets for the api. Options that are not set are left out, so an
// older agent fails only on options it doesn't know and that are really used.
func EncodeTargets(targets []RemoteTarget) ([]byte, error) {
	list := make([]map[string]any, 0, len(targets))
	for _, t := range targets {
		opts, err := optionsOf(t.Config)
		if err != nil {
			return nil, err
		}
		maps.DeleteFunc(opts, func(_ string, v any) bool { return isUnset(v) })
		list = append(list, map[string]any{"certificate": t.Certificate, "target": t.Target, "integration": t.Type, t.Type: opts})
	}
	data, err := yaml.Marshal(map[string]any{"targets": list})
	if err != nil {
		return nil, fmt.Errorf("failed to encode targets: %w", err)
	}
	return data, nil
}

// DecodeTargets parses the answer of the api. A target this version can't read is reported in
// the error, the other targets are returned anyway.
func DecodeTargets(data []byte) ([]RemoteTarget, error) {
	var doc struct {
		Targets []yaml.Node `yaml:"targets"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("failed to decode targets: %w", err)
	}
	res := make([]RemoteTarget, 0, len(doc.Targets))
	var errs []error
	for i := range doc.Targets {
		var t RemoteTarget
		raw, err := yaml.Marshal(&doc.Targets[i])
		if err == nil {
			err = decodeStrict(raw, &t)
		}
		if err == nil && !nameRe.MatchString(t.Certificate) {
			err = fmt.Errorf("certificate name must match %s", nameRe)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("target %d of the server (%s): %w", i, t.Certificate, err))
			continue
		}
		res = append(res, t)
	}
	return res, errors.Join(errs...)
}

// LoadAgentOverrides reads agent.yml of an agent that gets its targets from the rotator. The
// entries may be partial, they are checked after the merge. A missing file means no overrides.
func LoadAgentOverrides(path string) ([]AgentCertificate, error) {
	var a Agent
	err := decodeFile(path, &a)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// a second pass tells which options are present: "sudo: false" differs from no sudo at all
	var raw struct {
		Certificates []map[string]any `yaml:"certificates"`
	}
	data, err := os.ReadFile(path) //nolint:gosec // path comes from the operator
	if err != nil {
		return nil, fmt.Errorf("failed to read config: %w", err)
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("failed to parse config %s: %w", path, err)
	}
	var errs []error
	for i := range a.Certificates {
		c := &a.Certificates[i]
		if !nameRe.MatchString(c.Name) {
			errs = append(errs, fmt.Errorf("certificates[%d]: name must match %s", i, nameRe))
		}
		if c.Type == "" {
			errs = append(errs, fmt.Errorf("certificates[%d] (%s): integration is not set", i, c.Name))
		}
		if block, ok := raw.Certificates[i][c.Type].(map[string]any); ok {
			c.present = slices.Sorted(maps.Keys(block))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("invalid agent config %s: %w", path, err)
	}
	return a.Certificates, nil
}

// MergeAgent combines targets of the rotator with agent.yml, where agent.yml wins option by
// option. An entry with an integration the rotator doesn't use for the certificate replaces the
// rotator's targets. notes are log lines about every value agent.yml has overridden.
func MergeAgent(remote []RemoteTarget, local []AgentCertificate) (certs []AgentCertificate, notes []string, err error) {
	var errs []error
	used := map[int]bool{} // remote targets agent.yml has something to say about
	for _, l := range local {
		var same []int
		known := false
		for i, r := range remote {
			known = known || r.Certificate == l.Name
			if r.Certificate == l.Name && r.Type == l.Type {
				same = append(same, i)
				used[i] = true
			}
		}
		switch {
		case len(same) == 1:
			merged, mergeNotes, err := mergeOne(remote[same[0]], l)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			certs, notes = append(certs, merged), append(notes, mergeNotes...)
		case len(same) > 1:
			errs = append(errs, fmt.Errorf("%s: the server has %d %s targets, it's not clear which one agent.yml overrides",
				l.Name, len(same), l.Type))
		default:
			certs = append(certs, l)
			if !known {
				continue
			}
			for i, r := range remote {
				if r.Certificate == l.Name && !hasLocal(local, r) {
					used[i] = true
					notes = append(notes, fmt.Sprintf("[WARN] %s: integration %s is taken from agent.yml, %s (%s) from the server is not applied",
						l.Name, l.Type, r.Type, r.Target))
				}
			}
		}
	}
	for i, r := range remote {
		if !used[i] {
			certs = append(certs, AgentCertificate{Name: r.Certificate, Config: r.Config})
		}
	}
	certs, err = dropKeystoreConflicts(certs)
	return certs, notes, errors.Join(append(errs, err)...)
}

func hasLocal(local []AgentCertificate, r RemoteTarget) bool {
	return slices.ContainsFunc(local, func(l AgentCertificate) bool { return l.Name == r.Certificate && l.Type == r.Type })
}

func mergeOne(r RemoteTarget, l AgentCertificate) (AgentCertificate, []string, error) {
	opts, err := optionsOf(r.Config)
	if err != nil {
		return AgentCertificate{}, nil, err
	}
	own, err := optionsOf(l.Config)
	if err != nil {
		return AgentCertificate{}, nil, err
	}
	var notes []string
	for _, key := range l.present {
		if reflect.DeepEqual(opts[key], own[key]) {
			continue
		}
		note := fmt.Sprintf("[WARN] %s: %s %s %v is taken from agent.yml, %v from the server is not applied",
			l.Name, l.Type, key, own[key], opts[key])
		if isUnset(opts[key]) {
			note = fmt.Sprintf("[INFO] %s: %s %s %v is taken from agent.yml, the server doesn't set it", l.Name, l.Type, key, own[key])
		}
		notes = append(notes, note)
		opts[key] = own[key]
	}
	data, err := yaml.Marshal(map[string]any{"integration": l.Type, l.Type: opts})
	if err != nil {
		return AgentCertificate{}, nil, fmt.Errorf("%s: failed to merge with agent.yml: %w", l.Name, err)
	}
	res := AgentCertificate{Name: l.Name}
	if err := decodeStrict(data, &res.Config); err != nil {
		return AgentCertificate{}, nil, fmt.Errorf("%s: failed to merge with agent.yml: %w", l.Name, err)
	}
	return res, notes, nil
}

// dropKeystoreConflicts leaves out certificates that would overwrite each other in one keystore.
func dropKeystoreConflicts(certs []AgentCertificate) ([]AgentCertificate, error) {
	byFile := map[string][]keystoreUser{}
	for _, c := range certs {
		if use, ok := c.KeystoreUse(c.Name); ok {
			byFile[use.File] = append(byFile[use.File], keystoreUser{cert: c.Name, use: use})
		}
	}
	var errs []error
	for file, users := range byFile {
		err := checkKeystores(map[string][]keystoreUser{file: users})
		if err == nil {
			continue
		}
		errs = append(errs, err)
		certs = slices.DeleteFunc(certs, func(c AgentCertificate) bool {
			use, ok := c.KeystoreUse(c.Name)
			return ok && use.File == file
		})
	}
	return certs, errors.Join(errs...)
}

// optionsOf returns the options block of the selected integration by yaml key.
func optionsOf(c integration.Config) (map[string]any, error) {
	data, err := yaml.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("failed to encode %s options: %w", c.Type, err)
	}
	var all map[string]any
	if err := yaml.Unmarshal(data, &all); err != nil {
		return nil, fmt.Errorf("failed to decode %s options: %w", c.Type, err)
	}
	opts, ok := all[c.Type].(map[string]any)
	if !ok {
		return map[string]any{}, nil
	}
	return opts, nil
}

func isUnset(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Slice {
		return rv.Len() == 0
	}
	return rv.IsZero()
}

func decodeStrict(data []byte, out any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("failed to parse: %w", err)
	}
	return nil
}
