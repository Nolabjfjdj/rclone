package manifest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// memBackend is an in-memory Backend with optimistic concurrency.
type memBackend struct {
	mu      sync.Mutex
	data    []byte
	version int
	failN   int // number of upcoming Store calls to fail
	stores  int
}

func (b *memBackend) Load(context.Context) ([]byte, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.version == 0 {
		return nil, "", nil
	}
	return append([]byte(nil), b.data...), fmt.Sprint(b.version), nil
}

func (b *memBackend) Store(_ context.Context, data []byte, expect string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stores++
	if b.failN > 0 {
		b.failN--
		return "", errors.New("boom")
	}
	cur := ""
	if b.version != 0 {
		cur = fmt.Sprint(b.version)
	}
	if cur != expect {
		return "", ErrConflict
	}
	b.version++
	b.data = append([]byte(nil), data...)
	return fmt.Sprint(b.version), nil
}

func open(t *testing.T, b Backend) *Store {
	t.Helper()
	s, err := Open(context.Background(), b, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{"": "/", "/": "/", `\a\b`: "/a/b", "a/b/": "/a/b", "/a/../b": "/b"} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q)=%q want %q", in, got, want)
		}
	}
}

func TestIsHidden(t *testing.T) {
	if !IsHidden("/"+FileName) || !IsHidden(`\`+FileName) || !IsHidden("/"+"."+"RCLONE-winacl.JSON") {
		t.Error("manifest should be hidden")
	}
	if IsHidden("/sub/" + FileName) {
		t.Error("only the root manifest is hidden")
	}
}

func TestSetGetPersist(t *testing.T) {
	b := &memBackend{}
	s := open(t, b)
	s.Set("/", "D:root")
	s.Set(`\Docs\File.txt`, "D:file")
	if v, ok := s.Get("/docs/file.TXT"); !ok || v != "D:file" {
		t.Fatalf("case-insensitive get: %q %v", v, ok)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.Dirty() {
		t.Error("should be clean after flush")
	}
	s2 := open(t, b) // simulates remount
	if v, _ := s2.Get("/Docs/File.txt"); v != "D:file" {
		t.Errorf("not persisted: %q", v)
	}
	if v, _ := s2.Get("/"); v != "D:root" {
		t.Errorf("root not persisted: %q", v)
	}
}

func TestCaseSensitive(t *testing.T) {
	s, _ := Open(context.Background(), &memBackend{}, false)
	s.Set("/A", "x")
	if _, ok := s.Get("/a"); ok {
		t.Error("case sensitive store matched different case")
	}
}

func TestDeleteSubtree(t *testing.T) {
	s := open(t, &memBackend{})
	for _, p := range []string{"/d", "/d/a", "/d/a/b", "/dd", "/x"} {
		s.Set(p, p)
	}
	s.Delete("/d")
	for _, p := range []string{"/d", "/d/a", "/d/a/b"} {
		if _, ok := s.Get(p); ok {
			t.Errorf("%s should be deleted", p)
		}
	}
	for _, p := range []string{"/dd", "/x"} {
		if _, ok := s.Get(p); !ok {
			t.Errorf("%s must survive (prefix match must be path based)", p)
		}
	}
}

func TestRename(t *testing.T) {
	s := open(t, &memBackend{})
	s.Set("/a", "a")
	s.Set("/a/f", "af")
	s.Set("/b", "old-b")
	s.Set("/b/gone", "gone")
	s.Rename("/a", "/b")
	if v, _ := s.Get("/b"); v != "a" {
		t.Errorf("/b = %q", v)
	}
	if v, _ := s.Get("/b/f"); v != "af" {
		t.Errorf("/b/f = %q", v)
	}
	for _, p := range []string{"/a", "/a/f", "/b/gone"} {
		if _, ok := s.Get(p); ok {
			t.Errorf("%s should not exist", p)
		}
	}
	s.Rename("/b/f", "/b/f") // no-op
	if _, ok := s.Get("/b/f"); !ok {
		t.Error("self rename must be a no-op")
	}
}

func TestRenameIntoOwnSubtreeSibling(t *testing.T) {
	s := open(t, &memBackend{})
	s.Set("/a", "a")
	s.Set("/ab", "ab")
	s.Rename("/a", "/c")
	if v, _ := s.Get("/ab"); v != "ab" {
		t.Error("/ab must not be moved by renaming /a")
	}
}

func TestConflictMerge(t *testing.T) {
	b := &memBackend{}
	a, c := open(t, b), open(t, b)
	ctx := context.Background()
	a.Set("/from-a", "A")
	c.Set("/from-c", "C")
	if err := a.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(ctx); err != nil { // conflicts, must merge
		t.Fatal(err)
	}
	final := open(t, b)
	for p, want := range map[string]string{"/from-a": "A", "/from-c": "C"} {
		if v, _ := final.Get(p); v != want {
			t.Errorf("%s = %q, want %q: update lost", p, v, want)
		}
	}
}

func TestConflictReplaysDeleteAndRename(t *testing.T) {
	b := &memBackend{}
	seed := open(t, b)
	seed.Set("/old", "o")
	seed.Set("/del", "d")
	seed.Flush(context.Background())
	a, c := open(t, b), open(t, b)
	c.Set("/other", "x")
	c.Flush(context.Background())
	a.Rename("/old", "/new")
	a.Delete("/del")
	if err := a.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	f := open(t, b)
	if _, ok := f.Get("/new"); !ok {
		t.Error("rename lost")
	}
	if _, ok := f.Get("/old"); ok {
		t.Error("old still present")
	}
	if _, ok := f.Get("/del"); ok {
		t.Error("delete lost")
	}
	if _, ok := f.Get("/other"); !ok {
		t.Error("concurrent writer's entry lost")
	}
}

func TestFlushErrorKeepsPending(t *testing.T) {
	b := &memBackend{failN: 1}
	s := open(t, b)
	s.Set("/a", "a")
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if !s.Dirty() {
		t.Fatal("pending changes must be kept after a failure")
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v, _ := open(t, b).Get("/a"); v != "a" {
		t.Error("not persisted after retry")
	}
}

type alwaysConflict struct{ memBackend }

func (b *alwaysConflict) Store(context.Context, []byte, string) (string, error) {
	return "", ErrConflict
}

func TestGivesUp(t *testing.T) {
	s := open(t, &alwaysConflict{})
	s.Set("/a", "a")
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("expected to give up")
	}
}

func TestCorruptAndNewer(t *testing.T) {
	for _, data := range []string{"{not json", `{"version":99,"entries":{}}`} {
		b := &memBackend{data: []byte(data), version: 1}
		if _, err := Open(context.Background(), b, true); err == nil {
			t.Errorf("Open(%q) should fail rather than silently dropping ACLs", data)
		}
	}
}

func TestConcurrentWriters(t *testing.T) {
	b := &memBackend{}
	const writers, per = 4, 25
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			s := open(t, b)
			for i := 0; i < per; i++ {
				s.Set(fmt.Sprintf("/w%d/f%d", w, i), "x")
				if err := s.Flush(context.Background()); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	f := open(t, b)
	if f.Len() != writers*per {
		t.Errorf("have %d entries, want %d: concurrent updates were lost", f.Len(), writers*per)
	}
}

func TestAutoFlush(t *testing.T) {
	b := &memBackend{}
	s := open(t, b)
	stop := s.AutoFlush(context.Background(), 10*time.Millisecond, nil)
	s.Set("/a", "a")
	deadline := time.Now().Add(2 * time.Second)
	for s.Dirty() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s.Dirty() {
		t.Fatal("auto flush did not run")
	}
	s.Set("/b", "b")
	if err := stop(); err != nil { // final flush
		t.Fatal(err)
	}
	if err := stop(); err != nil { // idempotent
		t.Fatal(err)
	}
	if _, ok := open(t, b).Get("/b"); !ok {
		t.Error("final flush on stop missing")
	}
}
