package db

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	_ "modernc.org/sqlite"

	"lxcapi/models"
)

func openTemp(t *testing.T, createSQL string) *gorm.DB {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "test.db")
	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	if createSQL != "" {
		if _, err := sqlDB.Exec(createSQL); err != nil {
			t.Fatalf("create: %v", err)
		}
	}
	gdb, err := gorm.Open(sqlite.Dialector{Conn: sqlDB}, &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return gdb
}

// 旧版扁平字段表结构。
const oldSchema = `CREATE TABLE "firewall_settings" (` +
	"`id` integer PRIMARY KEY AUTOINCREMENT," +
	"`enable` numeric NOT NULL DEFAULT false," +
	"`enable_fetv4` numeric NOT NULL DEFAULT false," +
	"`enable_fetv6` numeric NOT NULL DEFAULT false," +
	"`fet_block_minutes` integer NOT NULL DEFAULT 2," +
	"`enable_proxy_block` numeric NOT NULL DEFAULT false," +
	"`bridge_iface` text NOT NULL DEFAULT \"incusbr0\"," +
	"`enable_egress` numeric NOT NULL DEFAULT false," +
	"`enable_process_block` numeric NOT NULL DEFAULT false," +
	"`enable_process_block_v4` numeric NOT NULL DEFAULT false," +
	"`enable_process_block_v6` numeric NOT NULL DEFAULT false," +
	"`block_process_names` text DEFAULT \"xrayr|v2bx|v2node|soga|heka|board-node|arinode|oxrift\"," +
	"`process_scan_interval` integer NOT NULL DEFAULT 60," +
	"`domain_routes_json` text," +
	"`blocked_cidrs_json` text," +
	"`dns_blacklist` text," +
	"`cnip_v4_url` text," +
	"`cnip_v6_url` text," +
	"`settings_version` integer NOT NULL DEFAULT 0)"

var newColumns = []string{"basic", "fet", "proxy_block", "process_block", "route", "manual_block", "dns", "cnip"}

func TestEnsureFreshTable(t *testing.T) {
	gdb := openTemp(t, "")
	DB = gdb
	ensureFirewallSettings()
	ensureFirewallSettings() // 幂等

	if !gdb.Migrator().HasTable(&models.FirewallSettings{}) {
		t.Fatal("表未创建")
	}
	for _, col := range newColumns {
		if !gdb.Migrator().HasColumn(&models.FirewallSettings{}, col) {
			t.Fatalf("新列 %s 未创建", col)
		}
	}
	for _, col := range legacyFirewallColumns {
		if gdb.Migrator().HasColumn(&models.FirewallSettings{}, col) {
			t.Fatalf("旧列 %s 不应存在", col)
		}
	}
}

func TestEnsureDropsLegacyColumnsWithoutMigration(t *testing.T) {
	gdb := openTemp(t, oldSchema)
	DB = gdb
	if err := gdb.Exec(`INSERT INTO firewall_settings
		(id, enable, enable_fetv4, enable_fetv6, fet_block_minutes, enable_egress,
		 enable_process_block, enable_process_block_v4, enable_process_block_v6,
		 block_process_names, process_scan_interval)
		VALUES (1, 1, 1, 1, 2, 1, 1, 1, 1, 'old|names', 30)`).Error; err != nil {
		t.Fatal(err)
	}

	ensureFirewallSettings()
	ensureFirewallSettings() // 幂等

	for _, col := range legacyFirewallColumns {
		if gdb.Migrator().HasColumn(&models.FirewallSettings{}, col) {
			t.Fatalf("旧列 %s 未被删除", col)
		}
	}
	for _, col := range newColumns {
		if !gdb.Migrator().HasColumn(&models.FirewallSettings{}, col) {
			t.Fatalf("新列 %s 未创建", col)
		}
	}

	var count int64
	gdb.Model(&models.FirewallSettings{}).Count(&count)
	if count != 0 {
		t.Fatalf("旧数据应被清空，实际剩余 %d 行", count)
	}

	// 模拟 InitManager 重新创建默认行。
	s := models.FirewallSettings{ID: 1}
	if err := gdb.Create(&s).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.First(&s).Error; err != nil {
		t.Fatal(err)
	}
	if s.Enable {
		t.Fatal("默认 enable 应为 false")
	}
	if s.EnableFETV4 || s.EnableFETV6 {
		t.Fatal("默认 FET 开关应为 false")
	}
	if s.FETBypassMinutes != 60 {
		t.Fatalf("FETBypassMinutes = %d, want 60", s.FETBypassMinutes)
	}
	if s.EnableEgress {
		t.Fatal("默认 enable_egress 应为 false")
	}
	if s.EnableProcessBlockV4 || s.EnableProcessBlockV6 {
		t.Fatal("默认进程封锁开关应为 false")
	}
	if s.BlockProcessNames != models.DefaultBlockProcessNames {
		t.Fatalf("BlockProcessNames = %q", s.BlockProcessNames)
	}
	if s.ProcessScanInterval != 60 {
		t.Fatalf("ProcessScanInterval = %d, want 60", s.ProcessScanInterval)
	}
	if s.DomainRoutesJSON != "[]" || s.BlockedCIDRsJSON != "[]" {
		t.Fatalf("JSON 默认值不正确: routes=%q blocked=%q", s.DomainRoutesJSON, s.BlockedCIDRsJSON)
	}
}

func TestFirewallSettingsJSONRoundTrip(t *testing.T) {
	gdb := openTemp(t, "")
	DB = gdb
	ensureFirewallSettings()

	in := models.FirewallSettings{
		ID:                   1,
		Enable:               true,
		EnableEgress:         true,
		EnableFETV4:          true,
		EnableFETV6:          false,
		FETBypassMinutes:     15,
		EnableProxyBlock:     true,
		EnableProcessBlockV4: true,
		EnableProcessBlockV6: true,
		BlockProcessNames:    "xray|sing-box",
		ProcessScanInterval:  30,
		DomainRoutesJSON:     `[{"id":1,"name":"r1"}]`,
		EgressBypass:         []string{"container-a", "container-b"},
		BlockedCIDRsJSON:     `[{"id":1,"cidr":"1.2.3.0/24"}]`,
		DNSBlacklist:         "a.com\nb.com",
		CNIPV4URL:            "https://example.com/v4",
		CNIPV6URL:            "https://example.com/v6",
	}
	if err := gdb.Create(&in).Error; err != nil {
		t.Fatal(err)
	}

	// 存储列必须是 JSON。
	var raw struct {
		Basic        string `gorm:"column:basic"`
		FET          string `gorm:"column:fet"`
		ProxyBlock   string `gorm:"column:proxy_block"`
		ProcessBlock string `gorm:"column:process_block"`
		Route        string `gorm:"column:route"`
		ManualBlock  string `gorm:"column:manual_block"`
		DNS          string `gorm:"column:dns"`
		CNIP         string `gorm:"column:cnip"`
	}
	if err := gdb.Raw("SELECT basic, fet, proxy_block, process_block, route, manual_block, dns, cnip FROM firewall_settings WHERE id = 1").Scan(&raw).Error; err != nil {
		t.Fatal(err)
	}
	for name, val := range map[string]string{
		"basic": raw.Basic, "fet": raw.FET, "proxy_block": raw.ProxyBlock,
		"process_block": raw.ProcessBlock, "route": raw.Route, "manual_block": raw.ManualBlock,
		"dns": raw.DNS, "cnip": raw.CNIP,
	} {
		if val == "" || val[0] != '{' {
			t.Fatalf("列 %s 不是 JSON 对象: %q", name, val)
		}
	}

	var out models.FirewallSettings
	if err := gdb.First(&out).Error; err != nil {
		t.Fatal(err)
	}
	if out.Enable != in.Enable || out.EnableEgress != in.EnableEgress ||
		out.EnableFETV4 != in.EnableFETV4 || out.EnableFETV6 != in.EnableFETV6 ||
		out.FETBypassMinutes != in.FETBypassMinutes || out.EnableProxyBlock != in.EnableProxyBlock ||
		out.EnableProcessBlockV4 != in.EnableProcessBlockV4 || out.EnableProcessBlockV6 != in.EnableProcessBlockV6 ||
		out.BlockProcessNames != in.BlockProcessNames || out.ProcessScanInterval != in.ProcessScanInterval {
		t.Fatalf("扁平字段回读不一致: %+v", out)
	}
	if out.DomainRoutesJSON != in.DomainRoutesJSON {
		t.Fatalf("DomainRoutesJSON = %q, want %q", out.DomainRoutesJSON, in.DomainRoutesJSON)
	}
	if !reflect.DeepEqual(out.EgressBypass, in.EgressBypass) {
		t.Fatalf("EgressBypass = %v, want %v", out.EgressBypass, in.EgressBypass)
	}
	if out.BlockedCIDRsJSON != in.BlockedCIDRsJSON {
		t.Fatalf("BlockedCIDRsJSON = %q, want %q", out.BlockedCIDRsJSON, in.BlockedCIDRsJSON)
	}
	if out.DNSBlacklist != in.DNSBlacklist {
		t.Fatalf("DNSBlacklist = %q, want %q", out.DNSBlacklist, in.DNSBlacklist)
	}
	if out.CNIPV4URL != in.CNIPV4URL || out.CNIPV6URL != in.CNIPV6URL {
		t.Fatalf("CNIP URL 不一致: %q %q", out.CNIPV4URL, out.CNIPV6URL)
	}
}
