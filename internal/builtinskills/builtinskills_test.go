package builtinskills

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type tree map[string]string

func write(t *testing.T, root string, files tree) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func read(t *testing.T, root string) tree {
	t.Helper()
	files, _, err := readSkill(root)
	if err != nil {
		t.Fatal(err)
	}
	got := tree{}
	for rel, f := range files {
		if rel != stateName {
			got[rel] = string(f.data)
		}
	}
	return got
}

func sync(t *testing.T, image tree, skills string) Result {
	t.Helper()
	builtin := t.TempDir()
	write(t, builtin, image)
	res, err := Sync(builtin, skills)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func expect(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

func TestUpdateReplacesStockSkillsAndAddsNewOnes(t *testing.T) {
	skills := t.TempDir()
	sync(t, tree{"scan/SKILL.md": "v1", "scan/ref/old.md": "old", "scan/run.sh": "same"}, skills)
	image := tree{"scan/SKILL.md": "v2", "scan/new.md": "new", "scan/run.sh": "same", "extra/SKILL.md": "x"}
	res := sync(t, image, skills)
	expect(t, "result", res, Result{Installed: []string{"extra"}, Updated: []string{"scan"}})
	expect(t, "files", read(t, skills), image)
	if _, err := os.Stat(filepath.Join(skills, "scan", "ref")); !os.IsNotExist(err) {
		t.Errorf("the emptied directory is still there: %v", err)
	}
	expect(t, "second run", sync(t, image, skills), Result{})
}

func TestOperatorChangesAreKept(t *testing.T) {
	v1 := tree{
		"edited/SKILL.md": "v1", "added/SKILL.md": "v1", "trimmed/SKILL.md": "v1", "trimmed/ref.md": "v1",
		"deleted/SKILL.md": "v1", "stock/SKILL.md": "v1",
	}
	v2 := tree{}
	for rel := range v1 {
		v2[rel] = "v2"
	}
	v2["mine/SKILL.md"] = "shipped under the same name"

	skills := t.TempDir()
	sync(t, v1, skills)
	write(t, skills, tree{"edited/SKILL.md": "my edit", "added/note.md": "my note", "mine/SKILL.md": "my skill", "own/SKILL.md": "own"})
	for _, rel := range []string{"trimmed/ref.md", "deleted"} {
		if err := os.RemoveAll(filepath.Join(skills, rel)); err != nil {
			t.Fatal(err)
		}
	}
	want := tree{
		"edited/SKILL.md": "my edit", "added/SKILL.md": "v1", "added/note.md": "my note", "trimmed/SKILL.md": "v1",
		"mine/SKILL.md": "my skill", "own/SKILL.md": "own", "stock/SKILL.md": "v2",
	}
	res := sync(t, v2, skills)
	expect(t, "result", res, Result{
		Updated: []string{"stock"}, Deleted: []string{"deleted"},
		Customized: []string{"added", "edited", "mine", "trimmed"},
	})
	expect(t, "files", read(t, skills), want)

	if err := os.RemoveAll(filepath.Join(skills, "mine")); err != nil {
		t.Fatal(err)
	}
	expect(t, "deleted after an edit", sync(t, v2, skills).Deleted, []string{"deleted", "mine"})
}

// A volume made by an image without Sync has no state file: an old shipped
// version is recognized from shipped.txt, an edited one is not.
func TestFirstRunOnAnExistingDirectory(t *testing.T) {
	old := "old stock\n"
	saved := shippedFiles
	shippedFiles = hashOf([]byte(old)) + " stock/SKILL.md\n"
	t.Cleanup(func() { shippedFiles = saved })

	skills := t.TempDir()
	write(t, skills, tree{"stock/SKILL.md": "old stock\r\n", "edited/SKILL.md": "edited", "current/SKILL.md": "new"})
	res := sync(t, tree{"stock/SKILL.md": "new", "edited/SKILL.md": "new", "current/SKILL.md": "new", "added/SKILL.md": "new"}, skills)
	expect(t, "result", res, Result{Installed: []string{"added"}, Updated: []string{"stock"}, Customized: []string{"edited"}})
	expect(t, "files", read(t, skills), tree{
		"stock/SKILL.md": "new", "edited/SKILL.md": "edited", "current/SKILL.md": "new", "added/SKILL.md": "new",
	})
}

func TestInterruptedUpdateIsCompleted(t *testing.T) {
	skills := t.TempDir()
	sync(t, tree{"scan/a.md": "v1", "scan/b.md": "v1"}, skills)
	write(t, skills, tree{"scan/a.md": "v2", tempName: "partial"})
	image := tree{"scan/a.md": "v2", "scan/b.md": "v2"}
	expect(t, "result", sync(t, image, skills), Result{Updated: []string{"scan"}})
	expect(t, "files", read(t, skills), image)
}

func TestLinkedSkillIsNotFollowed(t *testing.T) {
	skills, outside := t.TempDir(), t.TempDir()
	write(t, outside, tree{"SKILL.md": "v1"})
	if err := os.Symlink(outside, filepath.Join(skills, "scan")); err != nil {
		t.Skip(err)
	}
	expect(t, "result", sync(t, tree{"scan/SKILL.md": "v1", "scan/b.md": "v1"}, skills), Result{Customized: []string{"scan"}})
	expect(t, "link target", read(t, outside), tree{"SKILL.md": "v1"})
}

func TestUnreadableStateChangesNothing(t *testing.T) {
	skills, builtin := t.TempDir(), t.TempDir()
	write(t, skills, tree{stateName: "{", "scan/SKILL.md": "v1"})
	write(t, builtin, tree{"scan/SKILL.md": "v2"})
	if _, err := Sync(builtin, skills); err == nil {
		t.Error("a damaged state file was accepted")
	}
	expect(t, "files", read(t, skills), tree{"scan/SKILL.md": "v1"})
}

func TestShippedListIsWellFormed(t *testing.T) {
	list := parseShipped(shippedFiles)
	if len(list) < 50 {
		t.Fatalf("only %d entries", len(list))
	}
	for entry := range list {
		hash, rel, ok := strings.Cut(entry, " ")
		if !ok || len(hash) != 64 || !strings.Contains(rel, "/") {
			t.Errorf("malformed entry %q", entry)
		}
	}
}
