package exec

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var (
	aptHost = hostManager{name: "apt", bin: "/usr/bin/apt-get"}
	dnfHost = hostManager{name: "dnf", bin: "/usr/bin/dnf"}
)

// Installed packages use the local listing (dpkg-query -L) and never touch the network: the upgrade path must not be
// judged "cannot determine landing paths" just because the repository is unreachable.
func TestLandingPaths_AptInstalledUsesLocalList(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{"nginx": true}}
	h.replies = map[string]fakeReply{
		"dpkg-query -L nginx": {out: ".\n/usr/sbin/nginx\n/etc/nginx/nginx.conf\n"},
	}
	withFakeHost(t, h)

	got, err := landingPaths(context.Background(), aptHost, "nginx", true)
	if err != nil {
		t.Fatalf("landingPaths: %v", err)
	}
	if got.skipped != "" {
		t.Errorf("skipped = %q, want 空(这次体检过了)", got.skipped)
	}
	want := []string{"/etc/nginx/nginx.conf", "/usr/sbin/nginx"}
	if strings.Join(got.paths, "|") != strings.Join(want, "|") {
		t.Fatalf("paths = %v, want %v", got.paths, want)
	}
	// Installed packages must never go over the network.
	for _, c := range h.calls {
		if len(c) > 1 && c[1] == "download" {
			t.Fatalf("已装包不该下载: %v", c)
		}
	}
}

// Not installed: download to a temp dir, then list contents. Download must run through runCmdInDir in the temp dir,
// and the listing must come from that .deb (dpkg-deb -c).
func TestLandingPaths_AptNotInstalledDownloads(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{}}
	withFakeHost(t, h)

	got, err := landingPaths(context.Background(), aptHost, "nginx", false)
	if err != nil {
		t.Fatalf("landingPaths: %v", err)
	}
	if len(h.dirCalls) == 0 {
		t.Fatalf("没有任何经 runCmdInDir 的调用:下载必须指定工作目录")
	}
	dc := h.dirCalls[0]
	if dc.name != "/usr/bin/apt-get" || len(dc.args) == 0 || dc.args[0] != "download" {
		t.Fatalf("dirCall = %+v, want apt-get download", dc)
	}
	if !filepath.IsAbs(dc.dir) {
		t.Fatalf("下载目录 = %q, want 临时目录的绝对路径", dc.dir)
	}

	var sawDebC bool
	for _, c := range h.calls {
		if c[0] != "dpkg-deb" || len(c) < 3 || c[1] != "-c" {
			continue
		}
		sawDebC = true
		if !strings.HasSuffix(c[2], ".deb") {
			t.Errorf("dpkg-deb -c 参数 = %q, want 一个 .deb", c[2])
		}
		if !strings.HasPrefix(c[2], dc.dir) {
			t.Errorf("dpkg-deb -c 参数 = %q, want 落在 %q 里", c[2], dc.dir)
		}
	}
	if !sawDebC {
		t.Fatalf("没有调用 dpkg-deb -c")
	}
	if len(got.paths) == 0 {
		t.Fatalf("paths = %v, want 非空", got.paths)
	}
}

// dnf installed: rpm -ql local listing.
func TestLandingPaths_DnfInstalledUsesRpmQl(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{"nginx": true}}
	h.replies = map[string]fakeReply{
		"rpm -ql nginx": {out: "/usr/sbin/nginx\n/etc/nginx/nginx.conf\n"},
	}
	withFakeHost(t, h)

	got, err := landingPaths(context.Background(), dnfHost, "nginx", true)
	if err != nil {
		t.Fatalf("landingPaths: %v", err)
	}
	if got.skipped != "" {
		t.Errorf("skipped = %q, want 空", got.skipped)
	}
	want := []string{"/etc/nginx/nginx.conf", "/usr/sbin/nginx"}
	if strings.Join(got.paths, "|") != strings.Join(want, "|") {
		t.Fatalf("paths = %v, want %v", got.paths, want)
	}
	for _, c := range h.calls {
		if len(c) > 1 && c[1] == "download" {
			t.Fatalf("已装包不该下载: %v", c)
		}
	}
}

// dnf not installed: dnf download --destdir <tmp> then rpm -qlp <tmp>/*.rpm.
func TestLandingPaths_DnfNotInstalledDownloads(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{}}
	withFakeHost(t, h)

	got, err := landingPaths(context.Background(), dnfHost, "nginx", false)
	if err != nil {
		t.Fatalf("landingPaths: %v", err)
	}
	if len(h.dirCalls) == 0 {
		t.Fatalf("没有任何经 runCmdInDir 的调用")
	}
	dc := h.dirCalls[0]
	if dc.name != "/usr/bin/dnf" || len(dc.args) < 2 || dc.args[0] != "download" {
		t.Fatalf("dirCall = %+v, want dnf download", dc)
	}
	if !containsArgPair(dc.args, "--destdir", dc.dir) {
		t.Errorf("argv = %v, want --destdir %s", dc.args, dc.dir)
	}
	var sawQlp bool
	for _, c := range h.calls {
		if c[0] == "rpm" && len(c) >= 3 && c[1] == "-qlp" {
			sawQlp = true
			if !strings.HasSuffix(c[2], ".rpm") || !strings.HasPrefix(c[2], dc.dir) {
				t.Errorf("rpm -qlp 参数 = %q, want %q 下的 .rpm", c[2], dc.dir)
			}
		}
	}
	if !sawQlp {
		t.Fatalf("没有调用 rpm -qlp")
	}
	if len(got.paths) == 0 {
		t.Fatalf("paths = %v, want 非空", got.paths)
	}
}

// Tool missing (dnf-plugins-core absent -> dnf reports No such command) -> no error, skipped
// non-empty: host environment issue, must not prevent the whole distro from installing packages.
func TestLandingPaths_ToolMissingSkips(t *testing.T) {
	h := &fakeHost{manager: "dnf", installed: map[string]bool{}}
	h.replies = map[string]fakeReply{
		"/usr/bin/dnf download": {out: "Error: No such command: download\n", err: errors.New("exit status 1")},
	}
	withFakeHost(t, h)

	got, err := landingPaths(context.Background(), dnfHost, "nginx", false)
	if err != nil {
		t.Fatalf("工具缺失不该报错: %v", err)
	}
	if got.skipped == "" {
		t.Fatalf("skipped = 空, want 说明本次未体检")
	}
	if len(got.paths) != 0 {
		t.Errorf("paths = %v, want 空", got.paths)
	}
}

// Tool present but no result this time (package missing) -> error (caller rejects), and must not masquerade
// as "tool missing".
func TestLandingPaths_DownloadFailsIsError(t *testing.T) {
	h := &fakeHost{manager: "apt", installed: map[string]bool{}}
	h.replies = map[string]fakeReply{
		"/usr/bin/apt-get download": {out: "E: Unable to locate package nope\n", err: errors.New("exit status 100")},
	}
	withFakeHost(t, h)

	got, err := landingPaths(context.Background(), aptHost, "nope", false)
	if err == nil {
		t.Fatalf("下载失败必须报错")
	}
	if !errors.Is(err, ErrPersistent) {
		t.Errorf("err = %v, want ErrPersistent", err)
	}
	if got.skipped != "" {
		t.Errorf("skipped = %q, want 空(这是查不到,不是工具缺失)", got.skipped)
	}
}

// No package file / more than one package file in the download dir -> cannot determine (error).
func TestSinglePackageFile_AmbiguousOrMissing(t *testing.T) {
	dir := t.TempDir()
	if _, err := singlePackageFile(dir, ".deb"); err == nil {
		t.Fatalf("空目录应当报错(查不到)")
	}
	if err := os.WriteFile(filepath.Join(dir, "a.deb"), []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := singlePackageFile(dir, ".deb"); err != nil {
		t.Fatalf("单个 .deb 应当成功: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.deb"), []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := singlePackageFile(dir, ".deb"); err == nil {
		t.Fatalf("两个 .deb 应当报错(多于一个算查不到)")
	}
}

func containsArgPair(args []string, key, val string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key && args[i+1] == val {
			return true
		}
	}
	return false
}

// runCmdInDirProduction must really pin the command's working directory to dir — the only guarantee that
// "downloads do not land in the agent working directory".
func TestRunCmdInDirProduction_RunsInDir(t *testing.T) {
	if _, err := exec.LookPath("pwd"); err != nil {
		t.Skip("宿主没有 pwd,跳过")
	}
	dir := t.TempDir()
	out, err := runCmdInDirProduction(context.Background(), dir, "pwd")
	if err != nil {
		t.Fatalf("runCmdInDirProduction: %v", err)
	}
	got, _ := filepath.EvalSymlinks(strings.TrimSpace(out))
	want, _ := filepath.EvalSymlinks(dir)
	if got != want {
		t.Errorf("pwd = %q, want %q", got, want)
	}
}

// A dpkg-deb -c symlink line looks like "<path> -> <target>": the last column is the **target**, not the landing path.
// Taking the last column makes both mistakes — a missed hit (./boot/x -> ../usr/lib/x loses the link's own location)
// and a false rejection (./usr/bin/foo -> /boot/vmlinuz treats the target as the landing path). The link's own location is the landing path.
func TestNormalizeDebContents_SymlinkUsesOwnPath(t *testing.T) {
	out := strings.Join([]string{
		"drwxr-xr-x root/root 0 2024-01-01 00:00 ./",
		"lrwxrwxrwx root/root 0 2024-01-01 00:00 ./boot/grub2 -> ../usr/lib/grub2",
		"lrwxrwxrwx root/root 0 2024-01-01 00:00 ./usr/bin/foo -> /boot/vmlinuz",
		"-rw-r--r-- root/root 12 2024-01-01 00:00 ./usr/share/doc/foo/README",
	}, "\n")

	got := normalizeDebContents(out)
	joined := strings.Join(got, "|")
	for _, want := range []string{"/boot/grub2", "/usr/bin/foo", "/usr/share/doc/foo/README"} {
		if !strings.Contains(joined, want) {
			t.Errorf("paths = %v, want 含 %s", got, want)
		}
	}
	for _, unwanted := range []string{"../usr/lib/grub2", "/boot/vmlinuz"} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("paths = %v, want 不含 %s(那不是落点)", got, unwanted)
		}
	}
	if hit, ok := criticalLandingHit(got); !ok || hit != "/boot/grub2" {
		t.Errorf("criticalLandingHit = (%q,%v), want (/boot/grub2,true)", hit, ok)
	}
}

// A path column in dpkg-deb -c may contain spaces (packages can install filenames with spaces). Join from column 6
// to the end, never take just one column.
func TestNormalizeDebContents_PathWithSpace(t *testing.T) {
	out := "-rw-r--r-- root/root 12 2024-01-01 00:00 ./usr/share/doc/my pkg/README\n"
	got := normalizeDebContents(out)
	if len(got) != 1 || got[0] != "/usr/share/doc/my pkg/README" {
		t.Fatalf("paths = %v, want [/usr/share/doc/my pkg/README]", got)
	}
}

// Critical path matching: hits /boot, kernel modules, firmware, init; ordinary unit files and
// ordinary paths do **not** hit (false positives would kill normal installs).
func TestCriticalLandingHit(t *testing.T) {
	cases := []struct {
		name, path string
		want       bool
	}{
		{"内核", "/boot/vmlinuz-6.8.0-49-generic", true},
		{"引导器", "/boot/efi/EFI/redhat/grubx64.efi", true},
		{"/boot 本身", "/boot", true},
		{"内核模块", "/usr/lib/modules/6.8.0-49-generic/kernel/fs/ext4/ext4.ko", true},
		{"内核模块(lib)", "/lib/modules/6.8.0-49-generic/vmlinuz", true},
		{"固件", "/usr/lib/firmware/iwlwifi-9000-pu-b0-jf-b0-46.ucode", true},
		{"init", "/usr/lib/systemd/systemd", true},
		{"init(lib)", "/lib/systemd/systemd", true},
		// negative cases: path-component boundary and false positives
		{"边界-bootleg", "/bootleg/x", false},
		{"边界-modulesX", "/lib/modulesX/foo", false},
		{"边界-firmwareX", "/usr/lib/firmwareX/foo", false},
		{"普通 unit", "/usr/lib/systemd/system/nginx.service", false},
		{"普通路径", "/usr/sbin/nginx", false},
		{"init 的邻居", "/usr/lib/systemd/systemd-journald", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hit, ok := criticalLandingHit([]string{tc.path})
			if ok != tc.want {
				t.Fatalf("criticalLandingHit(%q) = (%q, %v), want ok=%v", tc.path, hit, ok, tc.want)
			}
			if ok && hit != tc.path {
				t.Errorf("hit = %q, want %q", hit, tc.path)
			}
		})
	}
}

// With multiple paths, return the **first** hit (used by message and audit).
func TestCriticalLandingHit_ReturnsFirstHit(t *testing.T) {
	hit, ok := criticalLandingHit([]string{
		"/usr/sbin/nginx",
		"/etc/nginx/nginx.conf",
		"/boot/vmlinuz-6.8.0-49-generic",
		"/lib/modules/6.8.0-49-generic/vmlinuz",
	})
	if !ok {
		t.Fatalf("criticalLandingHit: 应当命中")
	}
	if hit != "/boot/vmlinuz-6.8.0-49-generic" {
		t.Errorf("hit = %q, want %q", hit, "/boot/vmlinuz-6.8.0-49-generic")
	}
}

// Empty list is no hit (not a hit and not an error).
func TestCriticalLandingHit_EmptyIsNoHit(t *testing.T) {
	if hit, ok := criticalLandingHit(nil); ok {
		t.Errorf("hit = %q, ok = true, want 不命中", hit)
	}
}
