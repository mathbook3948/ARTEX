// Package builtinskills updates the shipped skills in a skill directory that
// outlives the image, such as the named volume of docker-compose.desktop.yml.
// Such a directory hides the skills baked into the image at the same path, so a
// newer image's skills would never reach the agents.
package builtinskills

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	stateName = ".builtin-skills.json"
	tempName  = ".builtin-skills.tmp"
)

// shippedFiles lists "<sha256> <path>" for each version of each skill file
// released before Sync kept its own state. It tells an old stock file from an
// edited one in a directory Sync has not seen yet. Later versions are recorded
// in the state file, so the list does not grow.
//
//go:embed shipped.txt
var shippedFiles string

// Result names the skills a Sync changed or left alone.
type Result struct {
	Installed []string
	Updated   []string
	// Customized skills differ from every shipped version and were not touched.
	Customized []string
	// Deleted skills were removed by the operator and were not restored.
	Deleted []string
}

type file struct {
	data []byte
	hash string
	exec bool
}

// state maps a skill to the file hashes Sync last installed. A skill with an
// entry and no directory was deleted by the operator.
type state map[string]map[string]string

// Sync copies the skills in builtinDir to skillDir. A skill is written only when
// it is missing or when each of its files is still as shipped, so skills the
// operator edited, created or deleted stay as they are.
func Sync(builtinDir, skillDir string) (Result, error) {
	var res Result
	if same, err := sameDir(builtinDir, skillDir); err != nil || same {
		return res, err
	}
	st, err := readState(skillDir)
	if err != nil {
		return res, err
	}
	entries, err := os.ReadDir(builtinDir)
	if err != nil {
		return res, err
	}
	shipped := parseShipped(shippedFiles)
	var failures []error
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if err := syncSkill(builtinDir, skillDir, e.Name(), st, shipped, &res); err != nil {
			failures = append(failures, fmt.Errorf("skill %s: %w", e.Name(), err))
		}
	}
	if err := writeState(skillDir, st); err != nil {
		failures = append(failures, err)
	}
	return res, errors.Join(failures...)
}

func syncSkill(builtinDir, skillDir, name string, st state, shipped map[string]bool, res *Result) error {
	want, regular, err := readSkill(filepath.Join(builtinDir, name))
	if err != nil {
		return err
	}
	if !regular {
		return errors.New("the shipped skill contains a file that is not regular")
	}
	recorded, known := st[name]
	target := filepath.Join(skillDir, name)
	info, err := os.Lstat(target)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return err
	}
	if missing && known {
		res.Deleted = append(res.Deleted, name)
		return nil
	}
	have := map[string]file{}
	if !missing {
		stock := info.IsDir()
		if stock {
			if have, stock, err = readSkill(target); err != nil {
				return err
			}
		}
		if !stock || !asShipped(name, have, want, recorded, shipped) {
			if !known {
				st[name] = map[string]string{}
			}
			res.Customized = append(res.Customized, name)
			return nil
		}
	}
	changed, err := install(skillDir, name, have, want)
	if err != nil {
		return err
	}
	hashes := make(map[string]string, len(want))
	for rel, f := range want {
		hashes[rel] = f.hash
	}
	st[name] = hashes
	switch {
	case missing:
		res.Installed = append(res.Installed, name)
	case changed:
		res.Updated = append(res.Updated, name)
	}
	return nil
}

// asShipped reports whether no file of an installed skill was edited, added or
// deleted by the operator. A file of the new version counts as shipped, so an
// interrupted Sync is completed by the next one.
func asShipped(name string, have, want map[string]file, recorded map[string]string, shipped map[string]bool) bool {
	for rel, f := range have {
		if f.hash != recorded[rel] && f.hash != want[rel].hash && !shipped[f.hash+" "+path.Join(name, rel)] {
			return false
		}
	}
	for rel := range recorded {
		_, present := have[rel]
		_, wanted := want[rel]
		if wanted && !present {
			return false
		}
	}
	return true
}

func install(skillDir, name string, have, want map[string]file) (changed bool, err error) {
	for _, rel := range sortedKeys(want) {
		if old, ok := have[rel]; ok && old.hash == want[rel].hash {
			continue
		}
		changed = true
		if err := writeFile(skillDir, filepath.Join(skillDir, name, filepath.FromSlash(rel)), want[rel]); err != nil {
			return changed, err
		}
	}
	for _, rel := range sortedKeys(have) {
		if _, ok := want[rel]; ok {
			continue
		}
		changed = true
		if err := os.Remove(filepath.Join(skillDir, name, filepath.FromSlash(rel))); err != nil {
			return changed, err
		}
		// Remove fails on a directory that still holds files, which ends the walk up.
		for dir := path.Dir(rel); dir != "."; dir = path.Dir(dir) {
			if os.Remove(filepath.Join(skillDir, name, filepath.FromSlash(dir))) != nil {
				break
			}
		}
	}
	return changed, nil
}

// writeFile replaces dst in one step. The temporary file stays outside the skill:
// one left there by a crash would look like a file the operator added.
func writeFile(skillDir, dst string, f file) error {
	mode := fs.FileMode(0o644)
	if f.exec {
		mode = 0o755
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(skillDir, tempName)
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.WriteFile(tmp, f.data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// readSkill returns the files under root by slash-separated relative path.
// regular is false when root holds a symlink or another special file.
func readSkill(root string) (files map[string]file, regular bool, err error) {
	files = map[string]file{}
	regular = true
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			regular = false
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = file{data: data, hash: hashOf(data), exec: info.Mode()&0o111 != 0}
		return nil
	})
	return files, regular, err
}

// hashOf ignores the line ending style: an image built from a Windows checkout
// carries CRLF copies of the same files.
func hashOf(data []byte) string {
	sum := sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
	return hex.EncodeToString(sum[:])
}

func parseShipped(list string) map[string]bool {
	set := map[string]bool{}
	for line := range strings.Lines(list) {
		set[strings.TrimSpace(line)] = true
	}
	return set
}

func sameDir(a, b string) (bool, error) {
	ai, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	bi, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(ai, bi), nil
}

func readState(skillDir string) (state, error) {
	raw, err := os.ReadFile(filepath.Join(skillDir, stateName))
	if errors.Is(err, fs.ErrNotExist) {
		return state{}, nil
	}
	if err != nil {
		return nil, err
	}
	st := state{}
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", stateName, err)
	}
	return st, nil
}

func writeState(skillDir string, st state) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(skillDir, filepath.Join(skillDir, stateName), file{data: append(raw, '\n')})
}

func sortedKeys(m map[string]file) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
