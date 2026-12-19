package exec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// 回滚句柄:一次变更留下的"可还原锚点"。
//
// 句柄是**不透明串**:控制面只负责存下来、以后原样送回,不解析它。格式由
// 本包定义,解析也只有本包一处实现(见 ParseHandle),免得格式在两个包之间
// 悄悄走偏:
//
//	dnf-history:<id>            dnf 事务 id(十进制)
//	apt-log:<start-unix>:<pkg>  apt 历史日志条目的 Start-Date + 目标包
//	service-state:<b64>         apply 之前的 systemd 单元状态(JSON + base64url)
//
// apt 为什么锚日志而不是历史 id:apt 3.2 之前没有任何 history 子命令
// (Debian 13 / apt 3.0.4 的 `apt history-list` 是 "Invalid operation"),id
// 无从取得;而日志序号会被 logrotate 平移,存下来的旧句柄可能指向别的事务。
// Start-Date 是日志里不随轮转变动的那一项。
//
// 句柄为空 = 这次变更没有可还原锚点(控制面对高危变更据此拒绝)。
const (
	handleDnfHistory = "dnf-history:"
	handleAptLog     = "apt-log:"
	handleService    = "service-state:"
)

// 句柄前缀(去掉冒号)。给解析方分派用:句柄长什么样只有本包说了算。
const (
	// HandleDnfHistory 是 dnf 事务句柄的 kind 段。
	HandleDnfHistory = "dnf-history"
	// HandleAptLog 是 apt 历史日志句柄的 kind 段。
	HandleAptLog = "apt-log"
	// HandleService 是 systemd 单元状态句柄的 kind 段。
	HandleService = "service-state"
)

// ServiceState 是回滚要用的 systemd 单元**前置**状态。
//
// 只有 ActiveState / UnitFileState / SubState:回滚就是拿它们决定反向动词
// (停 → 起 / 启用 → 禁用),别的属性与"这次变更怎么撤"无关。
type ServiceState struct {
	Unit          string `json:"unit"`
	ActiveState   string `json:"active_state"`
	UnitFileState string `json:"unit_file_state"`
	SubState      string `json:"sub_state"`
}

// encodeServiceState 把前置状态编码成完整句柄(前缀 + JSON + base64url)。
//
// base64url 而不是原文:句柄要能安全地穿过 JSON / URL / shell 参数。
func encodeServiceState(unit string, st ServiceState) string {
	st.Unit = unit
	b, err := json.Marshal(st)
	if err != nil {
		return ""
	}
	return handleService + base64.RawURLEncoding.EncodeToString(b)
}

// DecodeServiceState 是 encodeServiceState 的逆运算。
//
// 导出它是因为 internal/rollback 生成回滚计划要按前置状态算反向动词 ——
// 句柄的编码格式只在本包实现一处。
func DecodeServiceState(s string) (ServiceState, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return ServiceState{}, fmt.Errorf("exec: decode service state: %v", err)
	}
	var st ServiceState
	if err := json.Unmarshal(b, &st); err != nil {
		return ServiceState{}, fmt.Errorf("exec: decode service state: %v", err)
	}
	return st, nil
}

// decodeHandle 拆句柄:(kind, id)。id 是前缀之后的那一段。
//
// 未知前缀一律报错(fail-closed):猜错 kind 会拿另一种回滚手段去动宿主。
func decodeHandle(h string) (kind, id string, err error) {
	switch {
	case strings.HasPrefix(h, handleDnfHistory):
		return HandleDnfHistory, strings.TrimPrefix(h, handleDnfHistory), nil
	case strings.HasPrefix(h, handleAptLog):
		return HandleAptLog, strings.TrimPrefix(h, handleAptLog), nil
	case strings.HasPrefix(h, handleService):
		return HandleService, strings.TrimPrefix(h, handleService), nil
	}
	return "", "", fmt.Errorf("exec: unknown rollback handle %q", h)
}

// ParseHandle 是 decodeHandle 的对外形态:internal/rollback 生成回滚计划时
// 要按同一张前缀表分派,句柄格式只在本包实现一处。
func ParseHandle(h string) (kind, id string, err error) {
	return decodeHandle(h)
}

// handleCollector 收集一次 apply 期间抓到的句柄素材。
//
// 为什么走 ctx 而不是让执行器直接把句柄返回:HandleProvider 的签名钉死在
// "apply 之后再问一次",而 service 的回滚依据是 apply **之前**的状态 ——
// 它只能在 Apply 里抓到。ctx 是同一次调用内唯一能把这块素材递给
// RollbackHandle 的通道。
type handleCollector struct {
	mu        sync.Mutex
	startedAt time.Time
	changed   bool
	service   string
}

func newHandleCollector() *handleCollector {
	return &handleCollector{startedAt: time.Now()}
}

// markChanged 记下"本次 apply 真的动了宿主"。
func (c *handleCollector) markChanged() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changed = true
}

// wasChanged 报告本次 apply 是否真的动过宿主。
func (c *handleCollector) wasChanged() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changed
}

// setService 记下 service 的前置状态句柄。
func (c *handleCollector) setService(h string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.service = h
}

// serviceHandle 取出 service 的前置状态句柄。
func (c *handleCollector) serviceHandle() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.service
}

// since 是本次 apply 的开始时刻,用来给包管理器的事务划时间窗。
func (c *handleCollector) since() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.startedAt
}

// handleCtxKey 是包内私有的 ctx key。
type handleCtxKey struct{}

// withCollector 把收集器挂到 ctx 上。
func withCollector(ctx context.Context, c *handleCollector) context.Context {
	return context.WithValue(ctx, handleCtxKey{}, c)
}

// collectorFrom 取出 ctx 上的收集器;没有就返回 nil(直接调执行器时)。
func collectorFrom(ctx context.Context) *handleCollector {
	c, _ := ctx.Value(handleCtxKey{}).(*handleCollector)
	return c
}
