package collector

import (
	"errors"
	"testing"
)

func TestQueueLimitsOrderAndAbandonment(t *testing.T) {
	q, err := NewQueue(3)
	if err != nil {
		t.Fatal(err)
	}
	for i := byte(1); i <= 3; i++ {
		if err := q.Add(Entry{Line: []byte{i}}); err != nil {
			t.Fatal(err)
		}
	}
	if !q.Full() || q.Add(Entry{Line: []byte{4}}) == nil {
		t.Fatal("capacity exceeded")
	}
	outputError := errors.New("controlled write failure")
	var got byte
	remaining, err := q.Drain(func(entry Entry) error {
		got++
		if entry.Line[0] != got {
			t.Fatal("queue reordered")
		}
		if got == 2 {
			return outputError
		}
		return nil
	})
	if remaining != 1 || !errors.Is(err, outputError) || q.Len() != 0 {
		t.Fatalf("remaining=%d err=%v", remaining, err)
	}
}
