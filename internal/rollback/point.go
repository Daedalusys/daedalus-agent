package rollback

import (
	"github.com/Daedalusys/daedalus-sdk/objectmodel"
	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"

	"github.com/Daedalusys/daedalus-agent/internal/filespec"
)

// Point is the rollback-point shape for an intent.
type Point int

const (
	// PointNone means the change has no restorable snapshot point: it mutated host state that file-level restore cannot recover.
	PointNone Point = iota
	// PointFile means the rollback point is a copy of one file, handled by the built-in copy backend.
	PointFile
	// PointTree means the rollback point is a content-addressed snapshot of a named set of paths, handled by the
	// built-in tree backend. It differs from PointFile only in the backup shape, not in host capability.
	PointTree
	// PointVolume means the rollback point is at the volume layer. No producer emits it: volume-level restore belongs
	// to daedalus-atomic (bootc image layer + subvolumes), and LVM's lvconvert --merge
	// only takes effect after unmount or reboot, so the agent cannot promise immediate restore. The constant is reserved so
	// SelectBackend pins the semantics of the shape + host-capability inputs; wire a producer when the atomic side lands.
	PointVolume
)

// PointFor returns the rollback-point shape for a resource kind. Unknown kinds always return PointNone —
// an unknown kind must never be treated as having a rollback point.
//
// The only table is objectmodel.HasRollbackPoint; this package does not copy it, because a second hardcoded
// table would silently drift when the SDK adds or removes kinds.
func PointFor(kind string) Point {
	if objectmodel.HasRollbackPoint(objectmodel.Kind(kind)) {
		return PointFile
	}
	return PointNone
}

// PointForIntent extends PointFor with the spec shape: for the same file kind, the legacy shape
// (content only) is a single-file rollback point, while the entries shape is a directory rollback point.
//
// If the spec cannot be parsed, fall back to the single-file point from the kind: when the version shape is unknown,
// use the conservative "snapshot before write" behavior. If it really is a directory spec, the single-file snapshot
// fails on the directory and the host stays untouched — safer than deciding "no rollback point" and writing bare.
func PointForIntent(intent *agentv1.ApplyIntentRequest) Point {
	if intent == nil {
		return PointNone
	}
	point := PointFor(intent.Kind)
	if point != PointFile {
		return point
	}
	spec, err := filespec.Parse(intent.SpecJson)
	if err != nil {
		return point
	}
	if spec.IsLegacy() {
		return PointFile
	}
	return PointTree
}
