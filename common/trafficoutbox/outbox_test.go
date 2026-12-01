package trafficoutbox

import (
	"context"
	"errors"
	"testing"
)

func TestImmutableBatchesRemainScopedAcrossRestart(t *testing.T) {
	root := t.TempDir()
	box := New[int](root, "https://panel.example", 7)
	old := Batch[int]{ID: "batch", Listener: "first", Protocol: "vless", Revision: 4, Traffic: []int{12}}
	next := old
	next.Listener = "next"
	next.Revision = 5
	next.Traffic = []int{10}
	for _, r := range []Batch[int]{old, next, old} {
		if err := box.Save(r); err != nil {
			t.Fatal(err)
		}
	}
	conflict := old
	conflict.Traffic = []int{42}
	if err := box.Save(conflict); err == nil {
		t.Fatal("overwrote immutable batch")
	}
	lost := errors.New("ACK lost")
	seen := map[string]int{}
	send := func(_ context.Context, r Batch[int]) error {
		seen[r.Listener]++
		if r.Listener == "first" && seen[r.Listener] == 1 {
			return lost
		}
		return nil
	}
	if err := box.Replay(t.Context(), send); !errors.Is(err, lost) {
		t.Fatalf("replay: %v", err)
	}
	if err := New[int](root, "https://panel.example", 8).Replay(t.Context(), send); err != nil {
		t.Fatal(err)
	}
	restarted := New[int](root, "https://panel.example/", 7)
	if err := restarted.Replay(t.Context(), send); err != nil {
		t.Fatal(err)
	}
	if err := restarted.Replay(t.Context(), send); err != nil {
		t.Fatal(err)
	}
	if seen["first"] != 2 || seen["next"] != 1 {
		t.Fatalf("deliveries: %v", seen)
	}
}
