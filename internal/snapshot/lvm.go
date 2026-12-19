package snapshot

import "strings"

// probeLVM accepts only "has a volume group": vgs must list a non-empty
// volume-group name for the host to count as having LVM snapshot capability.
//
// Why not accept LookPath("lvcreate") alone: many hosts have lvm2 installed
// with no volume group created (the tools ship in images); reporting LVM_SNAP
// would make the control plane think volume-layer snapshots work. Missing
// tools or failed commands are normal outcomes, not errors to report.
//
// A package-level variable for the same reason as probeBtrfs.
var probeLVM = func() (bool, error) {
	if _, err := execLookPath("vgs"); err != nil {
		return false, nil
	}
	out, err := runCommandOutput("vgs", "--noheadings", "-o", "vg_name")
	if err != nil {
		return false, nil
	}
	return strings.TrimSpace(string(out)) != "", nil
}
