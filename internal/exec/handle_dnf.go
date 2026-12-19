package exec

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/pkgquery"
)

// dnf half of the handle capture: read the dnf history and turn the
// transaction that changed the package into a rollback handle.
//
// Invariant: the captured id must belong to a transaction that mentions the
// package and started after the apply began; an id from any other
// transaction is a wrong rollback anchor.

// dnfHistoryEntry 是 dnf history --json 里的一条事务。
//
// Packages 用 RawMessage:dnf 的 packages 字段在不同版本里是字符串数组也
// 可能是对象数组,固定成一种形状会让整个历史解析直接失败。
type dnfHistoryEntry struct {
	ID             int64           `json:"id"`
	CommandLine    string          `json:"command_line"`
	Packages       json.RawMessage `json:"packages"`
	TransBeginTime int64           `json:"trans_begin_time"`
}

// captureDnfHandle 找本次 apply 对应的 dnf 事务 id。
//
// 匹配不到就返回空句柄 + nil:拿不到锚点不是错误,但绝不是"随便挑一个"
// ——回滚错的事务比没有回滚更糟。
//
// dnf4(Alma 9/10 的 4.14 / 4.20)不认 `--json`:那是 dnf5 的东西,在 dnf4 上
// 是 exit 2 的 usage。所以 JSON 走不通时退回文本界面,而不是把整条路径判死。
func captureDnfHandle(ctx context.Context, pkg string, since time.Time) (string, error) {
	out, err := runCmd(ctx, "dnf", "history", "--json")
	if err == nil {
		if entries, perr := parseDnfHistory(out); perr == nil {
			id, ok := matchDnfTransaction(entries, pkg, since)
			if !ok {
				return "", nil
			}
			return handleDnfHistory + strconv.FormatInt(id, 10), nil
		}
	}
	return captureDnfHandleText(ctx, pkg, since)
}

// dnfTextCandidates 是最多回查几条 `dnf history info`:本次 apply 的事务一定
// 在最近的几条里,往更早翻只会把"回滚错事务"的风险翻出来。
const dnfTextCandidates = 5

// captureDnfHandleText 走 dnf4 的文本界面取事务 id。
//
// `dnf history list` 只给 id 与截断的命令行,包清单要再问 `history info`;
// 任一候选解析不出时间就跳过它(不猜),全部不匹配才报错 —— 两条路径都拿不到
// 锚点时 APPLY 会把错误记下来并返回空句柄。
func captureDnfHandleText(ctx context.Context, pkg string, since time.Time) (string, error) {
	out, err := runCmd(ctx, "dnf", "history", "list")
	if err != nil {
		return "", fmt.Errorf("exec: dnf history list failed: %v", err)
	}
	ids := dnfHistoryIDs(out)
	if len(ids) == 0 {
		return "", fmt.Errorf("exec: dnf history list has no transaction id")
	}
	if len(ids) > dnfTextCandidates {
		ids = ids[:dnfTextCandidates]
	}
	for _, id := range ids {
		text, err := runCmd(ctx, "dnf", "history", "info", strconv.FormatInt(id, 10))
		if err != nil {
			continue
		}
		e, ok := parseDnfHistoryInfo(text)
		if !ok || !e.mentions(pkg) {
			continue
		}
		// 时间窗与 JSON 路径同语义:秒级时间戳留 5s 余量。
		if !e.Begin.IsZero() && !since.IsZero() && e.Begin.Unix() < since.Unix()-5 {
			continue
		}
		return handleDnfHistory + strconv.FormatInt(id, 10), nil
	}
	return "", fmt.Errorf("exec: dnf history has no transaction for package %q", pkg)
}

// dnfHistoryIDs 从 `dnf history list` 的表格里取事务 id,按大→小排好。
//
// 首列是 id,其余列是命令行/时间/动作;表头与分隔线首列不是数字,自然跳过。
func dnfHistoryIDs(out string) []int64 {
	seen := make(map[int64]struct{})
	var ids []int64
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		id, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || id < 0 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] > ids[j] })
	return ids
}

// dnfTextEntry 是 `dnf history info`(文本)里回滚要用的字段。
type dnfTextEntry struct {
	Begin       time.Time
	CommandLine string
	Packages    []string
}

// dnf history info 的键与冒号之间是多列空格,值里也可能带空格:宽松匹配。
var (
	reDnfBeginTime   = regexp.MustCompile(`^\s*Begin time\s*:\s*(.+?)\s*$`)
	reDnfCommandLine = regexp.MustCompile(`^\s*Command Line\s*:\s*(.*)$`)
)

// parseDnfHistoryInfo 解析 `dnf history info <id>` 的文本输出。
//
// 第二个返回值报告 Begin time 是否解析成功:时间解析不了就不能把这条当锚点。
// Packages Altered 段里每行是 "<动作> <nevra> <仓库>",包名从 nevra 剥。
func parseDnfHistoryInfo(out string) (dnfTextEntry, bool) {
	var e dnfTextEntry
	haveBegin := false
	inPackages := false
	for _, line := range strings.Split(out, "\n") {
		if m := reDnfBeginTime.FindStringSubmatch(line); m != nil {
			// dnf 打印的是宿主本地时间;用 UTC 解析会让时间窗按秒错位。
			t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", m[1], time.Local)
			if err != nil {
				return dnfTextEntry{}, false
			}
			e.Begin, haveBegin = t, true
			continue
		}
		if m := reDnfCommandLine.FindStringSubmatch(line); m != nil {
			e.CommandLine = strings.TrimSpace(m[1])
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "Packages Altered:" {
			inPackages = true
			continue
		}
		if !inPackages {
			continue
		}
		// 段结束:回到顶格的其他键(如 Scriptlet output)。
		if trimmed != "" && line[0] != ' ' && line[0] != '\t' {
			inPackages = false
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		if name := dnfNevraName(fields[1]); name != "" {
			e.Packages = append(e.Packages, name)
		}
	}
	return e, haveBegin
}

// mentions 报告这条事务是否动过 pkg:命令行或包清单提到都算。
func (e dnfTextEntry) mentions(pkg string) bool {
	if pkg == "" {
		return true
	}
	if e.CommandLine != "" && strings.Contains(e.CommandLine, pkg) {
		return true
	}
	for _, n := range e.Packages {
		if n == pkg {
			return true
		}
	}
	return false
}

// dnfNevraName 从 NEVRA("acl-2.4.0-1.el9_8.x86_64")里取出包名。
//
// 包名自己可以带 '-'("python3-dnf-plugins-core"),所以从右边剥:先去掉
// .arch,再去掉 release 和 version,剩下的才是名字。epoch 有两种位置
// ("1:foo-..." 与 "foo-1:..."),都要先剥掉,别让它混进包名。剥不出合法
// 名字返回空串(跳过这一行,不猜)。
func dnfNevraName(nevra string) string {
	s := strings.TrimSpace(nevra)
	if i := strings.LastIndex(s, "."); i >= 0 {
		s = s[:i] // .arch
	}
	// "foo-1:1.0-1.el40":epoch 在名字与版本之间,名字已经在它之前。
	if i := strings.Index(s, ":"); i > 0 && !isDigits(s[:i]) {
		dash := strings.LastIndex(s[:i], "-")
		if dash > 0 && isDigits(s[dash+1:i]) {
			return validDnfName(s[:dash])
		}
	}
	if i := strings.Index(s, ":"); i > 0 && isDigits(s[:i]) {
		s = s[i+1:] // "1:foo-1.0-1.el9"
	}
	for range 2 {
		i := strings.LastIndex(s, "-")
		if i < 0 {
			return ""
		}
		s = s[:i]
	}
	return validDnfName(s)
}

// validDnfName 只放行包管理器认得的名字;剥错了就当这一行解析失败。
func validDnfName(s string) string {
	if s == "" || !pkgquery.IsValidPackageName(s) {
		return ""
	}
	return s
}

// isDigits 报告 s 是否全为十进制数字且非空。
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// parseDnfHistory 解析 dnf history --json。
//
// 外层形状有两种:顶层数组,或带 history 字段的对象。两种都认。
func parseDnfHistory(out string) ([]dnfHistoryEntry, error) {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return nil, fmt.Errorf("exec: dnf history returned empty output")
	}
	var arr []dnfHistoryEntry
	if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
		return arr, nil
	}
	var doc struct {
		History []dnfHistoryEntry `json:"history"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err == nil {
		return doc.History, nil
	}
	return nil, fmt.Errorf("exec: cannot parse dnf history output")
}

// matchDnfTransaction 选出本次 apply 对应的事务:包名对得上,且不早于
// apply 开始的时间窗。取 id 最大的那条 —— 刚发生的变更在历史里排在最后。
func matchDnfTransaction(entries []dnfHistoryEntry, pkg string, since time.Time) (int64, bool) {
	var best int64
	found := false
	for _, e := range entries {
		if e.ID <= 0 {
			continue
		}
		if !entryMentionsPkg(e, pkg) {
			continue
		}
		// 时间窗:dnf 的事务时间戳是秒级,留 5s 余量给取整误差。
		if e.TransBeginTime > 0 && !since.IsZero() && e.TransBeginTime < since.Unix()-5 {
			continue
		}
		if e.ID > best {
			best, found = e.ID, true
		}
	}
	return best, found
}

// entryMentionsPkg 报告这条事务是否动过目标包。
//
// 事务里完全没有包信息时**不排除**它:信息缺失不等于对不上,再由时间窗
// 与"取最新一条"兜底;反过来把信息不全的事务一律排除,会漏掉真实的锚点。
func entryMentionsPkg(e dnfHistoryEntry, pkg string) bool {
	if pkg == "" {
		return true
	}
	if e.CommandLine != "" {
		return strings.Contains(e.CommandLine, pkg)
	}
	names := dnfEntryPackages(e.Packages)
	if len(names) == 0 {
		return true
	}
	for _, n := range names {
		if n == pkg {
			return true
		}
	}
	return false
}

// dnfEntryPackages 取出事务里的包名(字符串数组或对象数组都认)。
func dnfEntryPackages(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err == nil {
		return names
	}
	var objs []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &objs); err == nil {
		for _, o := range objs {
			names = append(names, o.Name)
		}
	}
	return names
}
