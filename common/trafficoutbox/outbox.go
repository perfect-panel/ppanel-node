// Package trafficoutbox persists immutable listener batches until the panel acknowledges them.
package trafficoutbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Batch is an immutable sampled delta with the grant revision and receipt identity.
type Batch[T any] struct {
	Revision int64  `json:"revision"`
	ID       string `json:"id"`
	Listener string `json:"listener"`
	Protocol string `json:"protocol"`
	Traffic  []T    `json:"traffic"`
}

// Box owns a private disk queue for one panel origin and server.
type Box[T any] struct {
	directory   string
	replay      chan struct{}
	lastAttempt string
	initMu      sync.Mutex
	ready       bool
}

// New opens the queue lazily; an empty root disables persistence.
func New[T any](root, host string, server int) *Box[T] {
	if root == "" {
		return nil
	}
	namespace := sha256.Sum256([]byte(fmt.Sprintf("%s\n%d", strings.TrimRight(host, "/"), server)))
	return &Box[T]{directory: filepath.Join(root, hex.EncodeToString(namespace[:])), replay: make(chan struct{}, 1)}
}

func fileName(listener, id string) string {
	digest := sha256.Sum256([]byte(listener + "\n" + id))
	return hex.EncodeToString(digest[:]) + ".json"
}

// Sync the newly created namespace and queue root in their parents before
// accepting the first batch. The bootstrap configuration directory exists.
func (b *Box[T]) ensureDirectory() error {
	b.initMu.Lock()
	defer b.initMu.Unlock()
	if b.ready {
		return nil
	}
	if err := os.MkdirAll(b.directory, 0o700); err != nil {
		return err
	}
	root := filepath.Dir(b.directory)
	if err := syncDir(filepath.Dir(root)); err != nil {
		return err
	}
	if err := syncDir(root); err != nil {
		return err
	}
	b.ready = true
	return nil
}

// Save transfers ownership of the sampled bytes to disk before any network attempt.
func (b *Box[T]) Save(record Batch[T]) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err = b.ensureDirectory(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(b.directory, ".pending-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	path := filepath.Join(b.directory, fileName(record.Listener, record.ID))
	if err = publishBatch(tmp.Name(), path); errors.Is(err, fs.ErrExist) {
		old, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if !bytes.Equal(old, data) {
			return errors.New("traffic batch ID reused with different contents")
		}
	} else if err != nil {
		return err
	}
	return syncDir(b.directory)
}

// Replay also reads batches for listeners absent from the current configuration.
// One failing destination does not prevent delivery to another.
func (b *Box[T]) Replay(ctx context.Context, send func(context.Context, Batch[T]) error) error {
	if b == nil {
		return nil
	}
	select {
	case b.replay <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-b.replay }()
	entries, err := os.ReadDir(b.directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var result error
	// A timed-out destination must not repeatedly take the entire replay budget
	// before a later file gets a chance. ReadDir returns entries in name order.
	start := sort.Search(len(entries), func(i int) bool { return entries[i].Name() > b.lastAttempt })
	for n := range entries {
		if err := ctx.Err(); err != nil {
			return errors.Join(result, err)
		}
		entry := entries[(start+n)%len(entries)]
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		b.lastAttempt = entry.Name()
		result = errors.Join(result, b.replayFile(ctx, entry.Name(), send))
	}
	return result
}

func (b *Box[T]) replayFile(ctx context.Context, name string, send func(context.Context, Batch[T]) error) error {
	path := filepath.Join(b.directory, name)
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var record Batch[T]
	if err = json.Unmarshal(data, &record); err != nil {
		return err
	}
	if record.ID == "" || fileName(record.Listener, record.ID) != name {
		return errors.New("invalid traffic batch file")
	}
	if err = send(ctx, record); err != nil {
		return err
	}
	return os.Remove(path)
}
