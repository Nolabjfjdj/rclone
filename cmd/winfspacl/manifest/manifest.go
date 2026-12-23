// Package manifest stores Windows security descriptors (as SDDL strings)
// for the paths of a remote, independently of any POSIX metadata.
//
// The manifest is a single JSON object kept at the root of the remote.
// When that remote is a crypt remote the manifest is encrypted like any
// other object. The package is portable and only depends on the standard
// library so that it can be tested on every platform.
package manifest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"path"
	"strings"
	"sync"
	"time"
)

// FileName is the name of the manifest object at the root of the remote.
// File systems must hide it, see IsHidden.
const FileName = ".rclone-winacl.json"

const formatVersion = 1

// maxFlushAttempts bounds the number of merge-and-retry rounds in Flush.
const maxFlushAttempts = 32

// ErrConflict is returned by Backend.Store when the stored manifest is not
// the version the caller based its update on.
var ErrConflict = errors.New("manifest: version conflict")

// Backend persists the raw manifest bytes.
type Backend interface {
	// Load returns the stored manifest and an opaque version token.
	// If no manifest exists it returns nil data and an empty version.
	Load(ctx context.Context) (data []byte, version string, err error)
	// Store replaces the manifest if the stored version is still
	// expect (empty meaning "no manifest yet"). Otherwise it must
	// return ErrConflict. It returns the new version token.
	Store(ctx context.Context, data []byte, expect string) (version string, err error)
}

type Principal struct {
	User     string   `json:"user"`
	Groups   []string `json:"groups"`
	DenyOnly []string `json:"denyOnly,omitempty"`
}

type file struct {
	Version    int               `json:"version"`
	Generation uint64            `json:"generation"`
	Principal  *Principal        `json:"principal,omitempty"`
	Entries    map[string]string `json:"entries"`
}

type opKind int

const (
	opSet opKind = iota
	opDelete
	opRename
)

type op struct {
	kind opKind
	a, b string // path, or old and new path for a rename
	sddl string
}

// Store is an in-memory view of the manifest with write-behind persistence.
type Store struct {
	backend         Backend
	caseInsensitive bool

	flushMu sync.Mutex // serialises Flush calls
	mu      sync.Mutex // protects the fields below
	entries        map[string]string
	principal      *Principal
	principalDirty bool
	version        string
	gen            uint64
	pending        []op
}

// Open loads the manifest from the backend. A missing manifest is an empty one.
func Open(ctx context.Context, b Backend, caseInsensitive bool) (*Store, error) {
	s := &Store{backend: b, caseInsensitive: caseInsensitive, entries: map[string]string{}}
	data, version, err := b.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("manifest: load: %w", err)
	}
	if entries, gen, principal, err := s.parse(data); err != nil {
		return nil, err
	} else {
		if entries != nil {
			s.entries, s.gen = entries, gen
		}
		s.principal = principal
	}
	s.version = version
	return s, nil
}

func (s *Store) parse(data []byte) (map[string]string, uint64, *Principal, error) {
	if len(data) == 0 {
		return nil, 0, nil, nil
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, 0, nil, fmt.Errorf("manifest: corrupt manifest: %w", err)
	}
	if f.Version > formatVersion {
		return nil, 0, nil, fmt.Errorf("manifest: format version %d is newer than supported version %d", f.Version, formatVersion)
	}
	entries := make(map[string]string, len(f.Entries))
	for k, v := range f.Entries {
		entries[s.key(k)] = v
	}
	return entries, f.Generation, f.Principal, nil
}

// Clean normalises a path to the form used in the manifest: slash
// separated, with a leading slash, "/" for the root.
func Clean(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	return path.Clean("/" + p)
}

func (s *Store) key(p string) string {
	p = Clean(p)
	if s.caseInsensitive {
		p = strings.ToLower(p)
	}
	return p
}

// IsHidden reports whether p designates the manifest itself, which file
// systems must never expose.
func IsHidden(p string) bool {
	return strings.EqualFold(Clean(p), "/"+FileName)
}

// Get returns the security descriptor recorded for p.
func (s *Store) Get(p string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.entries[s.key(p)]
	return v, ok
}

// Principal returns a copy of the Windows identity captured when the drive was first mounted.
func (s *Store) Principal() *Principal {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.principal == nil {
		return nil
	}
	p := *s.principal
	p.Groups = append([]string(nil), s.principal.Groups...)
	p.DenyOnly = append([]string(nil), s.principal.DenyOnly...)
	return &p
}

// SetPrincipal records the first mounting process identity without replacing an existing profile.
func (s *Store) SetPrincipal(p Principal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.principal != nil || p.User == "" {
		return
	}
	copy := p
	copy.Groups = append([]string(nil), p.Groups...)
	copy.DenyOnly = append([]string(nil), p.DenyOnly...)
	s.principal = &copy
	s.principalDirty = true
}

// Len returns the number of recorded entries.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Set records the security descriptor of p.
func (s *Store) Set(p, sddl string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := op{kind: opSet, a: s.key(p), sddl: sddl}
	s.apply(s.entries, o)
	s.pending = append(s.pending, o)
}

// Delete forgets p and everything below it.
func (s *Store) Delete(p string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := op{kind: opDelete, a: s.key(p)}
	s.apply(s.entries, o)
	s.pending = append(s.pending, o)
}

// Rename moves the entry of oldPath and everything below it to newPath.
// Entries previously at or below newPath are replaced.
func (s *Store) Rename(oldPath, newPath string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := op{kind: opRename, a: s.key(oldPath), b: s.key(newPath)}
	s.apply(s.entries, o)
	s.pending = append(s.pending, o)
}

func within(k, root string) bool {
	if root == "/" {
		return true
	}
	return k == root || strings.HasPrefix(k, root+"/")
}

func (s *Store) apply(m map[string]string, o op) {
	switch o.kind {
	case opSet:
		m[o.a] = o.sddl
	case opDelete:
		for k := range m {
			if within(k, o.a) {
				delete(m, k)
			}
		}
	case opRename:
		if o.a == o.b || o.a == "/" {
			return
		}
		moved := map[string]string{}
		for k, v := range m {
			if within(k, o.a) {
				moved[o.b+strings.TrimPrefix(k, o.a)] = v
				delete(m, k)
			}
		}
		for k := range m {
			if within(k, o.b) {
				delete(m, k)
			}
		}
		for k, v := range moved {
			m[k] = v
		}
	}
}

// Dirty reports whether there are changes not yet persisted.
func (s *Store) Dirty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending) > 0 || s.principalDirty
}

// Flush persists pending changes. If another writer changed the manifest
// in the meantime, its state is reloaded and the local changes are replayed
// on top of it before retrying. Backend I/O happens without holding the
// lock used by Get/Set, so lookups never wait for the network.
func (s *Store) Flush(ctx context.Context) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	for attempt := 0; attempt < maxFlushAttempts; attempt++ {
		s.mu.Lock()
		n := len(s.pending)
		if n == 0 && !s.principalDirty {
			s.mu.Unlock()
			return nil
		}
		gen, expect := s.gen+1, s.version
		var principal *Principal
		if s.principal != nil {
			p := *s.principal
			p.Groups = append([]string(nil), s.principal.Groups...)
			p.DenyOnly = append([]string(nil), s.principal.DenyOnly...)
			principal = &p
		}
		data, err := json.Marshal(file{Version: formatVersion, Generation: gen, Principal: principal, Entries: s.entries})
		s.mu.Unlock()
		if err != nil {
			return err
		}
		version, err := s.backend.Store(ctx, data, expect)
		if err == nil {
			s.mu.Lock()
			s.version, s.gen = version, gen
			s.pending = append([]op(nil), s.pending[n:]...)
			s.principalDirty = false
			s.mu.Unlock()
			return nil
		}
		if !errors.Is(err, ErrConflict) {
			return fmt.Errorf("manifest: store: %w", err)
		}
		remote, rv, err := s.backend.Load(ctx)
		if err != nil {
			return fmt.Errorf("manifest: reload after conflict: %w", err)
		}
		entries, rgen, remotePrincipal, err := s.parse(remote)
		if err != nil {
			return err
		}
		if entries == nil {
			entries = map[string]string{}
		}
		s.mu.Lock()
		for _, o := range s.pending {
			s.apply(entries, o)
		}
		s.entries, s.gen, s.version = entries, rgen, rv
		if remotePrincipal != nil {
			s.principal = remotePrincipal
			s.principalDirty = false
		}
		s.mu.Unlock()
		// Back off with jitter so that competing writers do not retry in lockstep.
		wait := time.Duration(1+rand.IntN(4*(attempt+1))) * time.Millisecond
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return fmt.Errorf("manifest: gave up after %d conflicting updates", maxFlushAttempts)
}

// AutoFlush flushes every interval until the returned function is called,
// which also performs a final flush and returns its error.
func (s *Store) AutoFlush(ctx context.Context, interval time.Duration, onError func(error)) (stop func() error) {
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := s.Flush(ctx); err != nil && onError != nil {
					onError(err)
				}
			case <-done:
				return
			}
		}
	}()
	var once sync.Once
	return func() (err error) {
		once.Do(func() {
			close(done)
			<-finished
			err = s.Flush(ctx)
		})
		return err
	}
}
