package egress

import (
	"sort"
	"strings"
	"sync"
)

// DomainMatcher 将域名与规则中的域名模式匹配。
// 模式支持：完整域名 "example.com"（隐含子域名）、
// 前缀通配 "*.cloudflare.com"、后缀 ".google.com"。
type DomainMatcher struct {
	exact    map[string]struct{} // 完整匹配（含子域名隐含）
	suffixes []string           // 后缀匹配（.google.com）
}

func NewDomainMatcher(patterns []string) *DomainMatcher {
	m := &DomainMatcher{exact: make(map[string]struct{})}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			m.suffixes = append(m.suffixes, p[1:]) // ".cloudflare.com"
		} else if strings.HasPrefix(p, ".") {
			m.suffixes = append(m.suffixes, p)
		} else {
			m.exact[trimTrailingDot(p)] = struct{}{}
			// 完整域名隐含子域名：example.com 也匹配 sub.example.com
			m.suffixes = append(m.suffixes, "."+p)
		}
	}
	sort.Strings(m.suffixes)
	return m
}

// Matches 判断 domain（已转小写）是否命中任一模式。
func (m *DomainMatcher) Matches(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	domain = trimTrailingDot(domain)
	if domain == "" {
		return false
	}
	if _, ok := m.exact[domain]; ok {
		return true
	}
	// 后缀匹配
	for _, sfx := range m.suffixes {
		if strings.HasSuffix(domain, sfx) {
			return true
		}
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
	route   *Route
	matcher *DomainMatcher
}

func NewRouter() *Router {
	return &Router{}
}

// SetRoutes 原子替换全部路由（从数据库重建或更新时调用）。
func (r *Router) SetRoutes(routes []*Route) {
	entries := make([]*routeEntry, 0, len(routes))
	for _, rt := range routes {
		entries = append(entries, &routeEntry{
			route:   rt,
			matcher: NewDomainMatcher(rt.Domains),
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
func (r *Router) Match(domain string) *Route {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, e := range r.routes {
		if e.matcher.Matches(domain) {
			return e.route
		}
	}
	return nil
}
