package egress

import (
	"sort"
	"strings"
	"sync"
)

// DomainMatcher 将域名与规则中的域名模式匹配。
//
// 支持两种语法（xray 路由风格）：
//   - full:www.example.com  —— 仅精确匹配，不含子域名
//   - domain:example.com    —— 匹配自身及所有子域名
//
// 裸写（无前缀）及旧式通配写法（*.example.com / .example.com）均按 domain: 语义处理，
// 以保持向后兼容。
type DomainMatcher struct {
	full   map[string]struct{} // full: —— 仅精确匹配
	domain map[string]struct{} // domain: —— 自身 + 子域名
}

// NewDomainMatcher 解析 patterns 列表，构建 DomainMatcher。
func NewDomainMatcher(patterns []string) *DomainMatcher {
	m := &DomainMatcher{
		full:   make(map[string]struct{}),
		domain: make(map[string]struct{}),
	}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		switch {
		case strings.HasPrefix(p, "full:"):
			// full: —— 精确匹配
			host := trimTrailingDot(strings.TrimPrefix(p, "full:"))
			if host != "" {
				m.full[host] = struct{}{}
			}
		case strings.HasPrefix(p, "domain:"):
			// domain: —— 自身 + 子域名
			host := trimTrailingDot(strings.TrimPrefix(p, "domain:"))
			if host != "" {
				m.domain[host] = struct{}{}
			}
		case strings.HasPrefix(p, "*."):
			// 旧式通配：*.example.com → domain:example.com
			host := trimTrailingDot(p[2:])
			if host != "" {
				m.domain[host] = struct{}{}
			}
		case strings.HasPrefix(p, "."):
			// 旧式后缀：.example.com → domain:example.com
			host := trimTrailingDot(p[1:])
			if host != "" {
				m.domain[host] = struct{}{}
			}
		default:
			// 裸写：example.com → domain:example.com
			host := trimTrailingDot(p)
			if host != "" {
				m.domain[host] = struct{}{}
			}
		}
	}
	return m
}

// Matches 判断 domain 是否命中任一模式。
func (m *DomainMatcher) Matches(domain string) bool {
	domain = trimTrailingDot(strings.ToLower(strings.TrimSpace(domain)))
	if domain == "" {
		return false
	}
	// full: 精确匹配
	if _, ok := m.full[domain]; ok {
		return true
	}
	// domain: 匹配自身或子域名
	// 逐级向上查找：sub.a.example.com → a.example.com → example.com
	d := domain
	for {
		if _, ok := m.domain[d]; ok {
			return true
		}
		dot := strings.IndexByte(d, '.')
		if dot < 0 {
			break
		}
		d = d[dot+1:]
	}
	return false
}

func trimTrailingDot(s string) string {
	return strings.TrimSuffix(s, ".")
}

// Route 表示一条域名分流规则（与 models.DomainRoute 对应，去除 ORM 字段）。
type Route struct {
	ID        uint
	Name      string
	Domains   []string
	Action    string // block / route
	IPFamily  string // as_is / ipv4 / ipv6 / prefer_ipv4 / prefer_ipv6
	Interface string
	Priority  int
}

// Router 按优先级将域名匹配到 Route。
type Router struct {
	mu     sync.RWMutex
	routes []*routeEntry
}

type routeEntry struct {
	route    *Route
	matcher  *DomainMatcher
	matchAll bool // 域名列表为空 → 默认路由，匹配所有流量
}

func NewRouter() *Router {
	return &Router{}
}

// SetRoutes 原子替换全部路由（从数据库重建或更新时调用）。
func (r *Router) SetRoutes(routes []*Route) {
	entries := make([]*routeEntry, 0, len(routes))
	for _, rt := range routes {
		entries = append(entries, &routeEntry{
			route:    rt,
			matcher:  NewDomainMatcher(rt.Domains),
			matchAll: len(rt.Domains) == 0,
		})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].route.Priority < entries[j].route.Priority
	})
	r.mu.Lock()
	r.routes = entries
	r.mu.Unlock()
}

// Match 返回域名命中的最高优先级规则；未命中返回 nil。
// 域名列表为空的默认路由会命中任意域名。
func (r *Router) Match(domain string) *Route {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.routes {
		if e.matchAll || e.matcher.Matches(domain) {
			return e.route
		}
	}
	return nil
}

// MatchDefault 返回最高优先级的默认路由（域名列表为空），用于无法嗅探域名的流量。
func (r *Router) MatchDefault() *Route {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.routes {
		if e.matchAll {
			return e.route
		}
	}
	return nil
}
