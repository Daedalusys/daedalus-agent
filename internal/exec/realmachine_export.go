//go:build realmachine

package exec

import (
	"context"
	"time"
)

// Export for realmachine builds (CI's package-manager-shapes job).
//
// capture* is unexported, while real-machine tests must call both capture (this package) and rollback.BuildPlan
// — rollback imports this package in reverse, so an in-package test would create an import cycle. So these two doors
// open only in realmachine builds: the production binary does not have them, and production API semantics are unchanged.
func CaptureAptHandleForRealMachine(ctx context.Context, pkg string, since time.Time) (string, error) {
	return captureAptHandle(ctx, pkg, since)
}

// CaptureDnfHandleForRealMachine is the realmachine export of captureDnfHandle.
func CaptureDnfHandleForRealMachine(ctx context.Context, pkg string, since time.Time) (string, error) {
	return captureDnfHandle(ctx, pkg, since)
}
