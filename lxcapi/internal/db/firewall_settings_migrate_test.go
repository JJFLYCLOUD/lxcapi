package db

import (
	"database/sql"
	"path/filepath"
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

const oldSchema = `CREATE TABLE "firewall_settings" (` +
	"`id` integer PRIMARY KEY AUTOINCREMENT," +
	"`enable_fetv4` numeric NOT NULL DEFAULT false," +
	"`enable_fetv6` numeric NOT NULL DEFAULT false," +
	"`fet_block_minutes` integer NOT NULL DEFAULT 2," +
	"`enable_proxy_block` numeric NOT NULL DEFAULT false," +
	"`enable` numeric NOT NULL DEFAULT false," +
	"`bridge_iface` text NOT NULL DEFAULT \"incusbr0\"," +
	"`enable_egress` numeric NOT NULL DEFAULT false," +
	"`enable_process_block` numeric NOT NULL DEFAULT false," +
	"`block_process_names` text DEFAULT \"xrayr|v2bx|v2node|soga|heka|board-node|arinode|oxrift\")"

// 历史中间版本：列存在但没有默认值
const partialSchema = `CREATE TABLE "firewall_settings" (` +
	"`id` integer PRIMARY KEY AUTOINCREMENT," +
	"`enable_fetv4` numeric NOT NULL DEFAULT false," +
	"`enable_fetv6` numeric NOT NULL DEFAULT false," +
	"`fet_block_minutes` integer NOT NULL DEFAULT 2," +
	"`enable_proxy_block` numeric NOT NULL DEFAULT false," +
	"`enable` numeric NOT NULL DEFAULT false," +
	"`bridge_iface` text NOT NULL DEFAULT \"incusbr0\"," +
	"`enable_egress` numeric NOT NULL DEFAULT false," +
	"`enable_process_block` numeric NOT NULL DEFAULT false," +
	"`block_process_names` text DEFAULT \"xrayr|v2bx|v2node|soga|heka|board-node|arinode|oxrift\"," +
	"`process_scan_interval` integer NOT NULL)"

func TestEnsureNoColumn(t *testing.T) {
	gdb := openTemp(t, oldSchema)
	DB = gdb
	ensureFirewallSettings()
	ensureFirewallSettings() // 幂等

	var typ string
	var notnull int
	var dflt sql.NullString
	gdb.Raw("SELECT type, \"notnull\", dflt_value FROM pragma_table_info('firewall_settings') WHERE name='process_scan_interval'").Row().Scan(&typ, &notnull, &dflt)
	if typ == "" {
		t.Fatal("process_scan_interval 未创建")
	}
	if notnull != 1 || dflt.String != "60" {
		t.Fatalf("列定义不正确: type=%s notnull=%d default=%v", typ, notnull, dflt)
	}
}

func TestEnsurePartial(t *testing.T) {
	gdb := openTemp(t, partialSchema)
	DB = gdb
	gdb.Exec("INSERT INTO firewall_settings (id, process_scan_interval) VALUES (1, 0)")
	ensureFirewallSettings()
	ensureFirewallSettings() // 幂等

	var typ string
	var notnull int
	var dflt sql.NullString
	gdb.Raw("SELECT type, \"notnull\", dflt_value FROM pragma_table_info('firewall_settings') WHERE name='process_scan_interval'").Row().Scan(&typ, &notnull, &dflt)
	if notnull != 1 || dflt.String != "60" {
		t.Fatalf("列定义未修复: type=%s notnull=%d default=%v", typ, notnull, dflt)
	}
	var val int
	gdb.Raw("SELECT process_scan_interval FROM firewall_settings WHERE id=1").Row().Scan(&val)
	if val != 60 {
		t.Fatalf("值未规范化: %d", val)
	}
}

func TestMigrateProcessBlockFamilyLegacy(t *testing.T) {
	gdb := openTemp(t, oldSchema)
	DB = gdb
	ensureFirewallSettings()
	if err := gdb.Exec("INSERT INTO firewall_settings (id, enable_process_block) VALUES (1, 1)").Error; err != nil {
		t.Fatal(err)
	}

	migrateProcessBlockFamily()
	migrateProcessBlockFamily() // 幂等

	var s models.FirewallSettings
	if err := gdb.First(&s).Error; err != nil {
		t.Fatal(err)
	}
	if !s.EnableProcessBlockV4 || !s.EnableProcessBlockV6 {
		t.Fatalf("旧开关未迁移为双栈: v4=%v v6=%v", s.EnableProcessBlockV4, s.EnableProcessBlockV6)
	}
	if s.EnableProcessBlock {
		t.Fatal("迁移后旧字段应被清理")
	}
}

func TestMigrateProcessBlockFamilyKeepsExplicitValues(t *testing.T) {
	gdb := openTemp(t, oldSchema)
	DB = gdb
	ensureFirewallSettings()
	if err := gdb.Exec("INSERT INTO firewall_settings (id, enable_process_block, enable_process_block_v4, enable_process_block_v6) VALUES (1, 1, 1, 0)").Error; err != nil {
		t.Fatal(err)
	}

	migrateProcessBlockFamily()

	var s models.FirewallSettings
	if err := gdb.First(&s).Error; err != nil {
		t.Fatal(err)
	}
	if !s.EnableProcessBlockV4 || s.EnableProcessBlockV6 {
		t.Fatalf("不应覆盖已有地址族配置: v4=%v v6=%v", s.EnableProcessBlockV4, s.EnableProcessBlockV6)
	}
	if s.EnableProcessBlock {
		t.Fatal("迁移后旧字段应被清理")
	}
}

func TestMigrateFirewallDefaultsFETBlockMinutes(t *testing.T) {
	gdb := openTemp(t, oldSchema)
	DB = gdb
	ensureFirewallSettings()
	if err := gdb.Exec("INSERT INTO firewall_settings (id, fet_block_minutes) VALUES (1, 2)").Error; err != nil {
		t.Fatal(err)
	}

	migrateFirewallDefaults()
	migrateFirewallDefaults() // 幂等：版本号已升级

	var s models.FirewallSettings
	if err := gdb.First(&s).Error; err != nil {
		t.Fatal(err)
	}
	if s.FETBlockMinutes != 60 {
		t.Fatalf("FETBlockMinutes = %d, want 60", s.FETBlockMinutes)
	}
	if s.SettingsVersion != 1 {
		t.Fatalf("SettingsVersion = %d, want 1", s.SettingsVersion)
	}
}

func TestMigrateFirewallDefaultsKeepsCustomValue(t *testing.T) {
	gdb := openTemp(t, oldSchema)
	DB = gdb
	ensureFirewallSettings()
	if err := gdb.Exec("INSERT INTO firewall_settings (id, fet_block_minutes) VALUES (1, 30)").Error; err != nil {
		t.Fatal(err)
	}

	migrateFirewallDefaults()

	var s models.FirewallSettings
	if err := gdb.First(&s).Error; err != nil {
		t.Fatal(err)
	}
	if s.FETBlockMinutes != 30 {
		t.Fatalf("自定义值被覆盖: FETBlockMinutes = %d, want 30", s.FETBlockMinutes)
	}
	if s.SettingsVersion != 1 {
		t.Fatalf("SettingsVersion = %d, want 1", s.SettingsVersion)
	}
}

func TestEnsureFreshTable(t *testing.T) {
	gdb := openTemp(t, "")
	DB = gdb
	ensureFirewallSettings()
	ensureFirewallSettings()
	if !gdb.Migrator().HasTable(&models.FirewallSettings{}) {
		t.Fatal("表未创建")
	}
	var cnt int
	gdb.Raw("SELECT count(*) FROM pragma_table_info('firewall_settings') WHERE name='process_scan_interval' AND dflt_value='60'").Row().Scan(&cnt)
	if cnt != 1 {
		t.Fatal("新表列定义不正确")
	}
}
