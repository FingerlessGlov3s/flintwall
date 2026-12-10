package testbox

import (
	"context"
	"testing"
	"time"
)

// A test that never drains Started and Ended must not block the stand-in on its 17th run.
func TestToolDoesNotBlockWhenNobodyDrains(t *testing.T) {
	tool := NewTool()
	tool.Every = time.Millisecond
	done := make(chan int)
	go func() {
		n := 0
		for i := 0; i < 40; i++ {
			if _, err := tool.Action(context.Background(), "", "run", nil, "", map[string]any{"address": "192.0.2.1", "count": 1}); err != nil {
				t.Error(err)
			}
			n++
		}
		done <- n
	}()
	select {
	case n := <-done:
		if n != 40 {
			t.Fatalf("%d runs", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stand-in blocked: a run waits on an undrained channel")
	}
}

// Positive control: a test that does drain still sees every start and end.
func TestToolReportsToADrainingTest(t *testing.T) {
	tool := NewTool()
	tool.Every = time.Millisecond
	if _, err := tool.Action(context.Background(), "", "run", nil, "", map[string]any{"address": "192.0.2.1", "count": 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tool.Started:
	default:
		t.Fatal("no start recorded")
	}
	select {
	case err := <-tool.Ended:
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("no end recorded")
	}
}
