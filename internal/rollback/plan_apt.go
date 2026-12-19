package rollback

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-agent/internal/exec"
)

// apt half of the rollback plan builder: turn an apt history id into the
// steps that undo it.
//
// Invariant: the delete step only ever names paths dpkg records as that
// package's conffiles; anything no dpkg file list can prove stays in the
// human_review_required MANUAL step instead of an executable step.

// readAptHistoryLog 是读 apt 历史日志的注入缝(生产即 exec.ReadAptHistoryLog)。
var readAptHistoryLog = exec.ReadAptHistoryLog

// buildAptPlan 按 apt-log 句柄生成计划。
//
// 句柄只带 Start-Date 与目标包;计划期重新读日志精确定位条目:找不到、或
// 包不在该条目的变更集合里,都 fail-closed —— 拿不准是哪次变更就不动手。
func buildAptPlan(ctx context.Context, handle, id string, allower CommandAllower) (Plan, error) {
	startUnix, pkg, err := parseAptLogHandleID(id)
	if err != nil {
		return Plan{}, err
	}
	entries, err := readAptHistoryLog()
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrPlanUnsupported, err)
	}
	idx, entry, ok := findAptLogEntry(entries, startUnix)
	if !ok {
		return Plan{}, fmt.Errorf("%w: apt history log has no entry starting at %d", ErrPlanUnsupported, startUnix)
	}
	if !aptLogEntryHasPackage(entry, pkg) {
		return Plan{}, fmt.Errorf("%w: apt history entry at %d does not touch package %q", ErrPlanUnsupported, startUnix, pkg)
	}
	native, err := aptSupportsUndo()
	if err != nil {
		return Plan{}, err
	}
	// 序号只在"日志位置 == apt 的历史编号"时成立(logrotate 后不一定),
	// 所以必须拿 history-info 的 Start time 交叉核对;核对不上就退回退化
	// 计划 —— 用错序号会撤销别的事务。
	if native && aptEntryMatchesHistoryInfo(entry, idx) {
		undoID := strconv.Itoa(idx)
		cmd := aptUndoCommand(undoID)
		if err := allowCommand(allower, cmd); err != nil {
			return Plan{}, err
		}
		return Plan{
			Handle: handle,
			Steps: []Step{{
				Kind:      StepNativeUndo,
				Command:   cmd,
				Rationale: "apt 原生撤销历史条目 " + undoID + ";失败即冲突,不重试",
				Handle:    handle,
			}},
			AutoOK: true,
		}, nil
	}

	return buildAptDegradedPlan(handle, pkg, allower)
}

// buildAptDegradedPlan 是老 apt 的退化计划:卸载 → 删残留 conffiles → 人工核对。
//
// 为什么两步而不是直接 purge:purge 是包管理器自己的一次销毁动作,人审时看不到
// 它到底会删哪些路径。拆成 remove + rm conffiles 之后,删除目标就在计划里
// 逐条列出,且每条都能被 dpkg 的文件清单证明。
func buildAptDegradedPlan(handle, pkg string, allower CommandAllower) (Plan, error) {
	// 两条只读查询就是"凭什么删"的全部证据:包声明拥有的文件清单 + dpkg 记为
	// 配置文件的那些路径。任何一条查不到都整份计划失败 —— 只出一半证据的计划
	// 会让人在"看起来完整"的步骤上点同意。
	owned, err := dpkgOwnedPaths(pkg)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrPlanUnsupported, err)
	}
	conffiles, err := dpkgConffiles(pkg)
	if err != nil {
		return Plan{}, fmt.Errorf("%w: %v", ErrPlanUnsupported, err)
	}

	removeCmd := "apt-get remove -y " + pkg
	if err := allowCommand(allower, removeCmd); err != nil {
		return Plan{}, err
	}
	steps := []Step{{
		Kind:        StepPackageRemove,
		Command:     removeCmd,
		Rationale:   "宿主 apt 不支持原生 undo:卸载 " + pkg + " 以撤销本次安装。注意:不会还原被它替换的旧版本",
		HumanReview: true,
		Handle:      handle,
	}}

	// 只删 conffiles:apt-get remove 已经删掉非配置文件,残留下来的正是它们;
	// 删别的就是删 dpkg 没声明拥有的东西。
	deletable, unprovable := provableDeletePaths(conffiles, owned)
	if len(deletable) > 0 {
		rmCmd := "rm -rf " + strings.Join(deletable, " ")
		if err := allowCommand(allower, rmCmd); err != nil {
			return Plan{}, err
		}
		steps = append(steps, Step{
			Kind:        StepFileDelete,
			Command:     rmCmd,
			Rationale:   "删除 " + pkg + " 的残留配置文件:apt-get remove 保留 dpkg 记为 conffile 的路径,回滚要把它们一起删干净",
			HumanReview: true,
			Handle:      handle,
			Paths:       deletable,
			OwnedPaths:  owned,
		})
	}

	manual := "人工核对 " + pkg + " 的残留副作用:postinst/preinst 可能建过用户、组、服务或生成过文件,这些不在 dpkg 的文件清单里,无法证明,仍需人工核对"
	if len(unprovable) > 0 {
		manual += ";另有 " + strconv.Itoa(len(unprovable)) + " 个配置文件路径无法证明归属或无法用 argv 安全表达,未自动删除: " + strings.Join(unprovable, ", ")
	}
	steps = append(steps, Step{
		Kind:        StepManual,
		Rationale:   manual,
		HumanReview: true,
		Handle:      handle,
	})

	return Plan{Handle: handle, Steps: steps}, nil
}

// dpkgOwnedPaths 查 dpkg 里该包**声明拥有**的完整路径清单。
//
// 这是"凭什么删"的唯一证明来源:-L 列的是包自己的文件清单,不是"磁盘上
// 恰好有这些路径"。查不到就报错,不用空清单冒充"这个包没有文件"。
func dpkgOwnedPaths(pkg string) ([]string, error) {
	out, err := runCommandOutput("dpkg-query", "-L", pkg)
	if err != nil {
		return nil, fmt.Errorf("dpkg-query -L %s: %w", pkg, err)
	}
	return parsePathList(string(out)), nil
}

// dpkgConffiles 查 dpkg 记为配置文件(conffile)的路径。
func dpkgConffiles(pkg string) ([]string, error) {
	out, err := runCommandOutput("dpkg-query", "-W", "-f=${Conffiles}\\n", pkg)
	if err != nil {
		return nil, fmt.Errorf("dpkg-query -W conffiles %s: %w", pkg, err)
	}
	return parseConffiles(string(out))
}

// parsePathList 把 dpkg 的逐行清单变成路径切片。
func parsePathList(out string) []string {
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		paths = append(paths, unescapeDpkgPath(t))
	}
	return paths
}

// parseConffiles 解析 dpkg 的 ${Conffiles} 输出。
//
// 真机形状(dpkg 1.21,cat -A 核过)是:
//
//	<路径> <md5|newconffile> [obsolete|remove-on-upgrade]
//
// 前导空格是控制文件续行的格式;第二段是 .deb 里的 md5(该文件不在 .deb 里
// 时是字面量 newconffile),第三段才是 dpkg 的记账状态。把 md5 当状态词、
// 或只认两个旧状态词,都会让整条计划在真机上失败(第一版就是这样)。
//
// 路径里的空白等特殊字符 dpkg 已转义成 \ddd,所以按空白切词是安全的。
// 切不出这个形状的行一律报错:拿前缀当路径去 rm,删掉的可能是别的包的文件。
func parseConffiles(out string) ([]string, error) {
	var paths []string
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) < 2 || len(fields) > 3 {
			return nil, fmt.Errorf("%w: conffile line %q is not <path> <md5> [flag]", ErrPlanUnsupported, t)
		}
		if !isConffileChecksum(fields[1]) {
			return nil, fmt.Errorf("%w: conffile line %q has no md5sum", ErrPlanUnsupported, t)
		}
		if len(fields) == 3 && !isConffileStatus(fields[2]) {
			return nil, fmt.Errorf("%w: conffile line %q has an unknown flag", ErrPlanUnsupported, t)
		}
		if p := unescapeDpkgPath(fields[0]); p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// isConffileChecksum 报告第二段是否是 dpkg 记的校验和:32 位小写十六进制,
// 或 "newconffile"(该文件不在 .deb 里,由维护者脚本生成)。
func isConffileChecksum(s string) bool {
	if s == "newconffile" {
		return true
	}
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isConffileStatus 报告 dpkg 记在 conffile 记录后的状态词。
func isConffileStatus(s string) bool {
	return s == "obsolete" || s == "remove-on-upgrade"
}

// unescapeDpkgPath 还原 dpkg 清单里 \ddd(三位八进制)形式的转义。
//
// dpkg 用这套编码把空白、反斜杠等写进逐行清单(\040 是空格,\134 是反斜杠);
// 不还原的话,删除路径与拥有清单会各自带一身转义,永远对不上,白名单与归属
// 校验都会误判。
func unescapeDpkgPath(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' && i+3 < len(s) &&
			isOctDigit(s[i+1]) && isOctDigit(s[i+2]) && isOctDigit(s[i+3]) {
			v := int(s[i+1]-'0')*64 + int(s[i+2]-'0')*8 + int(s[i+3]-'0')
			if v <= 0xFF {
				b.WriteByte(byte(v))
				i += 4
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// isOctDigit 报告 c 是否是八进制数字(dpkg 的 \ddd 转义只认 0-7)。
func isOctDigit(c byte) bool { return c >= '0' && c <= '7' }

// provableDeletePaths 从 conffiles 里挑出"能证明归属、也能安全写进 rm argv"
// 的路径。
//
// 归属判定只有一种:路径必须**完全等于** dpkg 记为 conffile 的某条记录,并且
// 精确出现在 dpkg-query -L 的清单里 —— 两份 dpkg 记录互相印证。不做前缀
// 匹配,也不认目录:dpkg-query -L 本来就会列出 /etc、/usr 这些目录,按目录
// 前缀放行等于把"按包清理"变成"按任意目录清理"。
//
// 被挑掉的路径进第二个返回值:它们没法自动删,但必须让人看见,而不是静悄悄
// 留在磁盘上假装删过了。
func provableDeletePaths(conffiles, owned []string) (deletable, skipped []string) {
	ownedSet := make(map[string]struct{}, len(owned))
	for _, o := range owned {
		ownedSet[o] = struct{}{}
	}
	seen := make(map[string]struct{}, len(conffiles))
	for _, p := range conffiles {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		if _, ok := ownedSet[p]; !ok {
			skipped = append(skipped, p)
			continue
		}
		// rm 白名单只认绝对路径、且路径里不能有空白:表达不了的路径不能硬塞,
		// 否则整条删除步会被白名单拒掉。
		if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\n") {
			skipped = append(skipped, p)
			continue
		}
		deletable = append(deletable, p)
	}
	return deletable, skipped
}

// aptUndoCommand 是 apt ≥ 3.2 原生撤销的命令形状。
//
// 收在一个函数里:apt 各版本的子命令命名并不统一,真机核实后只改这里,
// 计划生成与命令白名单都不用动。
func aptUndoCommand(id string) string {
	return "apt history-undo " + id
}

// aptSupportsUndo 报告宿主的 apt 是否自带历史撤销(≥ 3.2)。
//
// 判不出来就报错而不是"当作老版本走退化路径":退化路径会卸载包,猜错方向
// 的代价比拒绝一次回滚大。
func aptSupportsUndo() (bool, error) {
	out, err := runCommandOutput("apt-get", "--version")
	if err != nil {
		return false, fmt.Errorf("rollback: apt-get --version: %w", err)
	}
	major, minor, ok := parseAptVersion(string(out))
	if !ok {
		return false, fmt.Errorf("%w: cannot parse apt version from %q", ErrPlanUnsupported, firstNonEmptyLine(string(out)))
	}
	return major > 3 || (major == 3 && minor >= 2), nil
}

// parseAptLogHandleID 拆 apt-log 句柄的 id:<start-unix>:<pkg>。
func parseAptLogHandleID(id string) (int64, string, error) {
	rawStart, pkg, ok := strings.Cut(id, ":")
	if !ok {
		return 0, "", fmt.Errorf("%w: apt log handle %q is not <start-unix>:<pkg>", ErrPlanUnsupported, id)
	}
	start, err := strconv.ParseInt(rawStart, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("%w: apt log start %q is not a unix time", ErrPlanUnsupported, rawStart)
	}
	if err := validatePackageName(pkg); err != nil {
		return 0, "", err
	}
	return start, pkg, nil
}

// findAptLogEntry 按 Start-Date 精确定位日志条目,并给出它在日志里的 0-based
// 位置(apt ≥ 3.2 的 history-info 编号就是它)。
//
// 用 Start-Date 而不是序号:序号会被 logrotate 平移,Start-Date 不会。
func findAptLogEntry(entries []exec.AptLogEntry, startUnix int64) (int, exec.AptLogEntry, bool) {
	for i, e := range entries {
		if e.StartDate.Unix() == startUnix {
			return i, e, true
		}
	}
	return 0, exec.AptLogEntry{}, false
}

// aptLogEntryHasPackage 报告这条日志条目是否动过 pkg。
func aptLogEntryHasPackage(e exec.AptLogEntry, pkg string) bool {
	for _, p := range e.Packages {
		if p == pkg {
			return true
		}
	}
	return false
}

// aptEntryMatchesHistoryInfo 用 apt 自己的 history-info 交叉核对日志序号。
//
// 第二个返回值来自 history-info 的 "Start time":只有它与日志条目的
// Start-Date 完全一致,才能确认"日志位置 idx"就是"事务 idx"。
func aptEntryMatchesHistoryInfo(entry exec.AptLogEntry, idx int) bool {
	out, err := runCommandOutput("apt", "history-info", strconv.Itoa(idx))
	if err != nil {
		return false
	}
	start, ok := aptHistoryInfoStart(string(out))
	return ok && start.Equal(entry.StartDate)
}

// aptHistoryInfoStart 从 history-info 的输出里取 "Start time"。
func aptHistoryInfoStart(out string) (time.Time, bool) {
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Start time:")
		if !ok {
			continue
		}
		t, err := exec.ParseAptLogTime(rest)
		if err != nil {
			return time.Time{}, false
		}
		return t, true
	}
	return time.Time{}, false
}

// aptHistoryPackage 从句柄取这次变更动的是哪个包。
//
// 包名从日志条目复核:句柄里的 pkg 必须真的出现在该条目的变更集合里,否则
// 句柄与日志对不上(旧机器 / 轮转后重号),不能拿它去卸载 —— "猜一个包"
// 等于删错东西。
func aptHistoryPackage(id string) (string, error) {
	startUnix, pkg, err := parseAptLogHandleID(id)
	if err != nil {
		return "", err
	}
	entries, err := readAptHistoryLog()
	if err != nil {
		return "", fmt.Errorf("rollback: read apt history log: %w", err)
	}
	_, entry, ok := findAptLogEntry(entries, startUnix)
	if !ok {
		return "", fmt.Errorf("%w: apt history log has no entry starting at %d", ErrPlanUnsupported, startUnix)
	}
	if !aptLogEntryHasPackage(entry, pkg) {
		return "", fmt.Errorf("%w: apt history entry at %d does not touch package %q", ErrPlanUnsupported, startUnix, pkg)
	}
	return pkg, nil
}

// parseAptVersion 从 "apt 2.4.11 (amd64)" 里取 major.minor。
func parseAptVersion(out string) (major, minor int, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		for _, f := range strings.Fields(line) {
			parts := strings.SplitN(f, ".", 3)
			if len(parts) < 2 {
				continue
			}
			maj, err1 := strconv.Atoi(parts[0])
			min, err2 := strconv.Atoi(parts[1])
			if err1 == nil && err2 == nil {
				return maj, min, true
			}
		}
	}
	return 0, 0, false
}
