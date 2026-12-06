package firewall

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"lxcapi/internal/core"
	"lxcapi/internal/lxc"
	"lxcapi/pkg/logger"
)

const (
	dnsBlacklistPath = "data/dns_blacklist.txt"
	dnsBlockBegin    = "# BEGIN lxcapi dns blacklist"
	dnsBlockEnd      = "# END lxcapi dns blacklist"
)

var dnsDomainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// LoadDNSBlacklist 实时读取本地 DNS 黑名单文件（每行一个域名）。
func LoadDNSBlacklist() ([]string, error) {
	data, err := os.ReadFile(dnsBlacklistPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return parseDNSDomains(string(data))
}

// SaveDNSBlacklist 保存黑名单到本地文件，并写入 Incus 网络的 raw.dnsmasq。
// 只写配置，不主动重载 dnsmasq。
func SaveDNSBlacklist(raw string) ([]string, error) {
	domains, err := parseDNSDomains(raw)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll("data", 0o750); err != nil {
		return nil, fmt.Errorf("创建 data 目录失败: %w", err)
	}
	content := ""
	if len(domains) > 0 {
		content = strings.Join(domains, "\n") + "\n"
	}
	if err := os.WriteFile(dnsBlacklistPath, []byte(content), 0o640); err != nil {
		return nil, fmt.Errorf("保存 DNS 黑名单文件失败: %w", err)
	}

	if err := ApplyDNSBlacklist(domains); err != nil {
		return domains, fmt.Errorf("黑名单已保存到文件，但写入 Incus 配置失败: %w", err)
	}
	return domains, nil
}

// ApplyDNSBlacklist 将域名列表合并进 Incus bridge 的 raw.dnsmasq 配置。
// 使用 address=/domain/# 返回 0.0.0.0/::，覆盖域名及子域名。
func ApplyDNSBlacklist(domains []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	bridge := core.GlobalConfig.LXC.BridgeName()
	client := lxc.DefaultClient()

	var info map[string]interface{}
	if err := client.Get(ctx, "/1.0/networks/"+bridge, &info); err != nil {
		return fmt.Errorf("读取网络 %s 配置失败: %w", bridge, err)
	}
	config, _ := info["config"].(map[string]interface{})
	existing, _ := config["raw.dnsmasq"].(string)

	merged := mergeDNSMasqBlacklist(existing, domains)
	if err := client.Patch(ctx, "/1.0/networks/"+bridge, map[string]interface{}{
		"config": map[string]interface{}{"raw.dnsmasq": merged},
	}); err != nil {
		return fmt.Errorf("更新网络 %s raw.dnsmasq 失败: %w", bridge, err)
	}

	logger.Info("防火墙: DNS 黑名单已写入 Incus 配置 (%d 条，未重载 dnsmasq)", len(domains))
	return nil
}

// mergeDNSMasqBlacklist 在保留用户原有 raw.dnsmasq 内容的前提下，
// 替换由本程序维护的标记块。
func mergeDNSMasqBlacklist(existing string, domains []string) string {
	var out []string
	skipping := false
	for _, line := range strings.Split(existing, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == dnsBlockBegin {
			skipping = true
			continue
		}
		if skipping {
			if trimmed == dnsBlockEnd {
				skipping = false
			}
			continue
		}
		out = append(out, line)
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}

	if len(domains) > 0 {
		out = append(out, dnsBlockBegin)
		for _, d := range domains {
			out = append(out, "address=/"+d+"/#")
		}
		out = append(out, dnsBlockEnd)
	}
	return strings.Join(out, "\n")
}

func parseDNSDomains(raw string) ([]string, error) {
	seen := make(map[string]struct{})
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		d := strings.TrimSpace(line)
		if d == "" || strings.HasPrefix(d, "#") {
			continue
		}
		d = strings.ToLower(d)
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if !dnsDomainPattern.MatchString(d) {
			return nil, fmt.Errorf("无效域名: %s", strings.TrimSpace(line))
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out, nil
}
