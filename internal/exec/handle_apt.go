package exec

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/pkgquery"
)

// apt half of the handle capture: read the apt history log and turn the
// transaction that changed the package into a rollback handle.
//
// Invariant: apt's id is its own log position, so it is resolved against the
// log entry's Start-Date and cross-checked before it is trusted as a
// rollback anchor.

// AptLogEntry 是 /var/log/apt/history.log 里的一条事务。
//
// Packages 只收 Install/Upgrade/Remove/Reinstall 行上的包名(已剥 :arch):
// 回滚要动的是这些包,Start-Date 则是定位这条事务的不变量。
type AptLogEntry struct {
	StartDate   time.Time
	CommandLine string
	Packages    []string
}

// aptHistoryLogPath 是 apt 记录事务历史的文件。apt 3.2 之前没有任何 history
// 子命令,这个文件是唯一可用的锚点来源。
var aptHistoryLogPath = "/var/log/apt/history.log"

// readFile 是读宿主文件的注入缝(测试替换;生产即 os.ReadFile)。
var readFile = os.ReadFile

// ReadAptHistoryLog 读取并解析宿主的 apt 历史日志。
func ReadAptHistoryLog() ([]AptLogEntry, error) {
	b, err := readFile(aptHistoryLogPath)
	if err != nil {
		return nil, fmt.Errorf("exec: read %s: %w", aptHistoryLogPath, err)
	}
	return ParseAptHistoryLog(string(b)), nil
}

// aptLogActions 是日志里会动包的键;其余键(Commandline / Requested-By...)不是
// 包清单,靠它们猜包名等于删错东西。
var aptLogActions = []string{"Install:", "Upgrade:", "Remove:", "Reinstall:"}

// ParseAptHistoryLog 把 history.log 切成事务条目。
//
// 日志是纯文本块,块之间空行分隔;一个块里的动作行可能很长,apt 会换行,
// 续行以空格开头(先拼回逻辑行再切包)。以下几类一律跳过、不猜:
//   - Start-Date 解析不了的块(没有不变量就不是锚点);
//   - 认不出的动作行 / 切不出合法包名的 token。
func ParseAptHistoryLog(text string) []AptLogEntry {
	var entries []AptLogEntry
	var cur AptLogEntry
	started := false

	flush := func() {
		if started {
			entries = append(entries, cur)
		}
		cur, started = AptLogEntry{}, false
	}

	for _, line := range logicalAptLogLines(text) {
		switch {
		case strings.HasPrefix(line, "Start-Date:"):
			flush()
			t, err := ParseAptLogTime(strings.TrimPrefix(line, "Start-Date:"))
			if err != nil {
				continue // 这个块没有可用的不变量
			}
			cur.StartDate, started = t, true
		case !started:
			continue
		case strings.HasPrefix(line, "Commandline:"):
			cur.CommandLine = strings.TrimSpace(strings.TrimPrefix(line, "Commandline:"))
		case strings.HasPrefix(line, "End-Date:"):
			flush()
		default:
			for _, action := range aptLogActions {
				if strings.HasPrefix(line, action) {
					cur.Packages = append(cur.Packages, aptLogPackages(strings.TrimPrefix(line, action))...)
					break
				}
			}
		}
	}
	flush()
	return entries
}

// logicalAptLogLines 把物理行拼成逻辑行:续行以空白开头,属于上一行。
func logicalAptLogLines(text string) []string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && len(lines) > 0 {
			lines[len(lines)-1] += " " + strings.TrimSpace(line)
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// aptLogPackages 从动作行的值里取包名。
//
// 形状是 "pkg:arch (version), pkg2:arch (version, automatic)":逗号既分隔包,
// 也出现在括号里,所以只在括号外切。切不出合法名字的 token 跳过。
func aptLogPackages(value string) []string {
	var names []string
	depth, start := 0, 0
	appendToken := func(tok string) {
		name := aptLogPackageName(tok)
		if name != "" {
			names = append(names, name)
		}
	}
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				appendToken(value[start:i])
				start = i + 1
			}
		}
	}
	appendToken(value[start:])
	return names
}

// aptLogPackageName 从 "hello:amd64 (2.10-5)" 里取出 hello。
func aptLogPackageName(token string) string {
	token = strings.TrimSpace(token)
	if i := strings.IndexAny(token, ": \t("); i >= 0 {
		token = token[:i]
	}
	if token == "" || !pkgquery.IsValidPackageName(token) {
		return ""
	}
	return token
}

// ParseAptLogTime 解析 apt 的历史时间("2026-11-06  10:28:29")。
//
// 日期与时间之间是两个空格,history.log 与 `apt history-info` 的 "Start time"
// 都用这个格式;日志写的是宿主本地时间,故按 Local 解析(否则时间窗会整体错位)。
func ParseAptLogTime(v string) (time.Time, error) {
	fields := strings.Fields(v)
	if len(fields) != 2 {
		return time.Time{}, fmt.Errorf("exec: cannot parse apt time %q", strings.TrimSpace(v))
	}
	return time.ParseInLocation("2006-01-02 15:04:05", fields[0]+" "+fields[1], time.Local)
}

// captureAptHandle 在 apt 历史日志里找本次 apply 留下的锚点。
//
// 取日志里**最后一条**同时满足"Start-Date 在本次 apply 之后(留 5s 取整
// 余量)"与"变更集合点到目标包"的条目。日志不存在 / 找不到都返回空句柄 +
// nil:拿不到锚点不是错误,但绝不乱挑。
func captureAptHandle(ctx context.Context, pkg string, since time.Time) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	entries, err := ReadAptHistoryLog()
	if err != nil {
		return "", nil
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if !aptEntryHasPackage(e, pkg) {
			continue
		}
		if !since.IsZero() && e.StartDate.Before(since.Add(-5*time.Second)) {
			continue
		}
		return handleAptLog + strconv.FormatInt(e.StartDate.Unix(), 10) + ":" + pkg, nil
	}
	return "", nil
}

// aptEntryHasPackage 报告这条日志条目是否动过 pkg。
func aptEntryHasPackage(e AptLogEntry, pkg string) bool {
	for _, p := range e.Packages {
		if p == pkg {
			return true
		}
	}
	return false
}
