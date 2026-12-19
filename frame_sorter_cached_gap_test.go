package quic

import (
	"testing"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
)

// Calling Values before each push primes its cache. Head reads the live node.
func TestFrameSorterCachedGapAdvances(t *testing.T) {
	s := newFrameSorter()
	for i := range protocol.ByteCount(3) {
		before := s.gapTree.Values()
		if len(before) != 1 || before[0].Start != i {
			t.Fatalf("before offset %d: gaps = %v", i, before)
		}
		if err := s.Push([]byte{'x'}, i, nil); err != nil {
			t.Fatal(err)
		}
		head := s.gapTree.Head()
		after := s.gapTree.Values()
		if head == nil || head.Start != i+1 || head.End != protocol.MaxByteCount ||
			len(after) != 1 || after[0].Start != head.Start || after[0].End != head.End {
			t.Fatalf("after offset %d: head = %v, cached gaps = %v", i, head, after)
		}
		if before[0].Start != i {
			t.Fatalf("push at %d changed the previous snapshot to %v", i, before)
		}
	}
}

func TestFrameSorterCachedGapAfterReordering(t *testing.T) {
	s := newFrameSorter()
	releases := [4]int{}
	push := func(index int, data string) {
		t.Helper()
		if err := s.Push([]byte(data), protocol.ByteCount(index*2), func() { releases[index]++ }); err != nil {
			t.Fatal(err)
		}
	}

	push(0, "ab")
	push(2, "ef")
	if gaps := s.gapTree.Values(); len(gaps) != 2 || gaps[0].Start != 2 || gaps[0].End != 4 ||
		gaps[1].Start != 6 || gaps[1].End != protocol.MaxByteCount {
		t.Fatalf("after reordering: gaps = %v", gaps)
	}
	if err := s.Peek(0, make([]byte, 3)); err != errTooLittleData {
		t.Fatalf("peek across gap: %v", err)
	}
	push(1, "cd")
	if gaps := s.gapTree.Values(); len(gaps) != 1 || gaps[0].Start != 6 {
		t.Fatalf("after filling gap: gaps = %v", gaps)
	}
	push(3, "gh")
	gaps := s.gapTree.Values()
	live := s.gapTree.Match(utils.ByteInterval{Start: 8, End: 9})
	if len(gaps) != 1 || len(live) != 1 || live[0].Start != 8 || gaps[0].Start != live[0].Start ||
		gaps[0].End != protocol.MaxByteCount || gaps[0].End != live[0].End {
		t.Fatalf("after resuming ordered delivery: cached = %v, matched = %v", gaps, live)
	}

	duplicates := 0
	if err := s.Push([]byte("gh"), 6, func() { duplicates++ }); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if err := s.Peek(0, buf); err != nil || string(buf) != "abcdefgh" {
		t.Fatalf("peek = %q, err = %v", buf, err)
	}
	if duplicates != 1 || releases != [4]int{} {
		t.Fatalf("before pop: duplicate releases = %d, original releases = %v", duplicates, releases)
	}
	for i, want := range []string{"ab", "cd", "ef", "gh"} {
		pos, data, done := s.Pop()
		if pos != protocol.ByteCount(2*i) || string(data) != want || done == nil || releases[i] != 0 {
			t.Fatalf("pop %d: offset = %d, data = %q, releases = %v", i, pos, data, releases)
		}
		done()
		if releases[i] != 1 {
			t.Fatalf("pop %d released the wrong frame: %v", i, releases)
		}
	}
	if pos, data, done := s.Pop(); pos != 8 || data != nil || done != nil || s.HasMoreData() {
		t.Fatalf("expected empty queue at 8, got offset %d, data %q", pos, data)
	}
	if duplicates != 1 || releases != [4]int{1, 1, 1, 1} {
		t.Fatalf("duplicate releases = %d, original releases = %v", duplicates, releases)
	}
}
