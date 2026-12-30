package store

import (
	"context"
	"testing"
	"time"
)

func TestMemoryRetryJobBumpsFenceToken(t *testing.T) {
	m := NewMemoryStore()
	ctx := context.Background()
	job := Job{
		JobID: "job_1", Kind: "run", Payload: map[string]any{"n": 1},
		Status: "FAILED", Attempts: 2, FenceToken: 3, CreatedAt: time.Now().UTC(),
	}
	if err := m.EnqueueJob(ctx, job); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	retried, err := m.RetryJob(ctx, "job_1")
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if retried.Status != "QUEUED" || retried.Attempts != 0 {
		t.Fatalf("unexpected retried job: %+v", retried)
	}
	if retried.FenceToken != 4 {
		t.Fatalf("retry must bump fence token, got %d", retried.FenceToken)
	}
	if _, err := m.RetryJob(ctx, "job_1"); err != ErrConflict {
		t.Fatalf("retry of queued job must conflict, got %v", err)
	}
}
