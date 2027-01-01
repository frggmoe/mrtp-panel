package clientlib

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestControllerRunExitErrorIsNonNilWithoutContextError(t *testing.T) {
	err := controllerRunExitError(context.Background())
	if err == nil || !strings.Contains(err.Error(), "controller.Run exited unexpectedly") {
		t.Fatalf("expected unexpected controller exit error, got %v", err)
	}
}

func TestControllerRunExitErrorPreservesContextOutcomes(t *testing.T) {
	deadlineCtx, cancelDeadline := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancelDeadline()
	<-deadlineCtx.Done()
	if err := controllerRunExitError(deadlineCtx); err != ErrTimeout {
		t.Fatalf("expected ErrTimeout for expired context, got %v", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := controllerRunExitError(canceledCtx); err == nil || !strings.Contains(err.Error(), "StartTunnel canceled") {
		t.Fatalf("expected cancellation error, got %v", err)
	}
}
