package db

import (
	"database/sql"
	"fmt"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"lxcapi/internal/core"
	"lxcapi/models"
	_ "modernc.org/sqlite"
	"strings"
)

var DB *gorm.DB

func Init() error {
	var err error
	cfg := core.GlobalConfig.System.Database

	switch cfg.Type {
	case "mysql":
		dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?charset=utf8mb4&parseTime=True&loc=Local",
			cfg.MySQL.User,
			cfg.MySQL.Password,
			cfg.MySQL.Host,
			cfg.MySQL.Port,
			cfg.MySQL.Database,
		)
		DB, err = gorm.Open(mysql.Open(dsn), &gorm.Config{})
	case "postgres":
		dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
			cfg.Postgres.Host,
			cfg.Postgres.Port,
			cfg.Postgres.User,
			cfg.Postgres.Password,
			cfg.Postgres.Database,
			cfg.Postgres.SSLMode,
		)
		DB, err = gorm.Open(postgres.Open(dsn), &gorm.Config{})
	default:
		dsn := cfg.SQLite.Path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
		sqlDB, err := sql.Open("sqlite", dsn)
		if err != nil {
			return err
		}
		// SQLite 只允许单写者：进程内所有读写共用一条连接，由 database/sql 排队，
		// 避免任务 Worker、流量监控和 HTTP 接口并发写导致 SQLITE_BUSY。
		// 注意：不要在 db.DB.Transaction 内嵌套调用全局 db.DB，否则单连接会自锁。
		sqlDB.SetMaxOpenConns(1)
		sqlDB.SetMaxIdleConns(1)
		sqlDB.SetConnMaxLifetime(0)
		DB, err = gorm.Open(sqlite.Dialector{Conn: sqlDB}, &gorm.Config{})
	}

	if err != nil {
		return err
	}

	// 先将历史文本列 traffic_usage 迁移为数值列，再 AutoMigrate 对齐模型，
	// 否则 GORM 对类型差异列的重建/变更可能失败或产生意外结果。
	migrateLegacyTrafficUsage()
	// memory_swap 由布尔开关改为 MB 数值，需在 AutoMigrate 前转换旧值。
	migrateLegacyMemorySwap()

	// firewall_settings 使用独立的建表逻辑，不交给 AutoMigrate。
	// 结构不匹配时直接重建表（不迁移旧数据），避免旧表 DDL 解析和逐列 ALTER
	// 在 SQLite 上的兼容性问题。详见 ensureFirewallSettings。
	migrateModels := []interface{}{
		&models.Container{},
		&models.PortMappingV4{},
		&models.PortMappingV6{},
		&models.NATConfigV4{},
		&models.NATConfigV6{},
		&models.IPv4Binding{},
		&models.IPv4Pool{},
		&models.Task{},
		&models.Template{},
		&models.PortRangeConfig{},
		&models.IPPoolSettings{},
		&models.AccessToken{},
		&models.IPv6NeighborConfig{},
	}
	if DB.Dialector.Name() != "sqlite" {
		// 非 SQLite 驱动没有上述解析缺陷，仍交给 AutoMigrate。
		migrateModels = append(migrateModels, &models.FirewallSettings{})
	}
	// firewall_settings 始终由独立逻辑维护：结构不匹配时直接重建（不迁移旧数据）。
	ensureFirewallSettings()

	if DB.Dialector.Name() == "sqlite" {
		// SQLite 不走 GORM 自带 AutoMigrate：其对 uniqueIndex+size 字段的列类型
		// 判断存在误判，会重建整张表，并在旧库无引号列定义上直接报错。
		// 详见 sqlite_migrate.go。
		if err := migrateSQLite(migrateModels...); err != nil {
			return err
		}
	} else {
		if err := DB.AutoMigrate(migrateModels...); err != nil {
			return err
		}
	}

	// 新增的 JSON 配置列在旧库中可能为 NULL，统一初始化为空对象。
	initFirewallJSONColumns()
	migrateLockedToTrafficOver()
	dropLegacyColumns()
	return nil
}

// firewallJSONColumns 是 firewall_settings 当前使用的 JSON 配置列。
var firewallJSONColumns = []string{"basic", "fet", "proxy_block", "process_block", "route", "manual_block", "dns", "cnip"}

// initFirewallJSONColumns 将新增的 JSON 配置列中的 NULL 初始化为空对象，
// 避免 GORM 扫描 NULL 到 string 失败。幂等。
func initFirewallJSONColumns() {
	if !DB.Migrator().HasTable(&models.FirewallSettings{}) {
		return
	}
	for _, col := range firewallJSONColumns {
		q := fmt.Sprintf("UPDATE firewall_settings SET %s = '{}' WHERE %s IS NULL OR %s = ''", col, col, col)
		if err := DB.Exec(q).Error; err != nil {
			fmt.Printf("初始化防火墙 JSON 列 %s 失败: %v\n", col, err)
			return
		}
	}
}

// legacyFirewallColumns 是被 JSON 列取代的旧字段。
var legacyFirewallColumns = []string{
	"enable",
	"enable_egress",
	"enable_fetv4",
	"enable_fetv6",
	"fet_block_minutes",
	"enable_proxy_block",
	"enable_process_block",
	"enable_process_block_v4",
	"enable_process_block_v6",
	"block_process_names",
	"process_scan_interval",
	"domain_routes_json",
	"blocked_cidrs_json",
	"dns_blacklist",
	"cnip_v4_url",
	"cnip_v6_url",
	"settings_version",
	"bridge_iface",
}

// firewallSettingsSchemaCurrent 判断表是否已经是新的 JSON 结构。
func firewallSettingsSchemaCurrent(m gorm.Migrator) bool {
	for _, col := range firewallJSONColumns {
		if !m.HasColumn(&models.FirewallSettings{}, col) {
			return false
		}
	}
	for _, col := range legacyFirewallColumns {
		if m.HasColumn(&models.FirewallSettings{}, col) {
			return false
		}
	}
	return true
}

// migrateLegacyTrafficUsage 将旧版 traffic_usage 文本列（如 "1.2345"）转为原生数值列。
// 已存在的表且列为文本类型时才迁移；新库/已数值化则直接跳过（幂等）。
func migrateLegacyTrafficUsage() {
	if !DB.Migrator().HasTable(&models.Container{}) {
		return
	}

	isText := false
	if types, err := DB.Migrator().ColumnTypes(&models.Container{}); err == nil {
		for _, t := range types {
			if t.Name() != "traffic_usage" {
				continue
			}
			dt := strings.ToUpper(t.DatabaseTypeName())
			if strings.Contains(dt, "CHAR") || strings.Contains(dt, "TEXT") || dt == "VARCHAR" {
				isText = true
			}
			break
		}
	}
	if !isText {
		return
	}

	switch DB.Dialector.Name() {
	case "mysql":
		// 旧文本值（含 ""）由 MySQL 自动转换，"" -> 0
		if err := DB.Exec("ALTER TABLE containers MODIFY COLUMN traffic_usage DOUBLE NULL").Error; err != nil {
			fmt.Printf("迁移 traffic_usage 列失败 (mysql): %v\n", err)
		}
	case "postgres":
		// 空串/NULL 无法直接 ::double precision，用 NULLIF 兜底为 NULL
		if err := DB.Exec("ALTER TABLE containers ALTER COLUMN traffic_usage TYPE DOUBLE PRECISION USING (NULLIF(traffic_usage, '')::double precision)").Error; err != nil {
			fmt.Printf("迁移 traffic_usage 列失败 (postgres): %v\n", err)
		}
	default:
		// SQLite：新建 REAL 列 -> 复制数据 -> 删旧列 -> 改名
		if err := DB.Exec("ALTER TABLE containers ADD COLUMN traffic_usage_new REAL").Error; err != nil {
			fmt.Printf("迁移 traffic_usage 列失败 (sqlite add): %v\n", err)
			return
		}
		if err := DB.Exec("UPDATE containers SET traffic_usage_new = CAST(traffic_usage AS REAL)").Error; err != nil {
			fmt.Printf("迁移 traffic_usage 列失败 (sqlite copy): %v\n", err)
			return
		}
		if err := DB.Exec("ALTER TABLE containers DROP COLUMN traffic_usage").Error; err != nil {
			fmt.Printf("迁移 traffic_usage 列失败 (sqlite drop): %v\n", err)
			return
		}
		if err := DB.Exec("ALTER TABLE containers RENAME COLUMN traffic_usage_new TO traffic_usage").Error; err != nil {
			fmt.Printf("迁移 traffic_usage 列失败 (sqlite rename): %v\n", err)
			return
		}
	}
}

// migrateLegacyMemorySwap 将旧的布尔型 memory_swap 转为 MB 数值。
// 旧值 true/1 统一转换为 128MB，false/0 转为 0（禁用）。
func migrateLegacyMemorySwap() {
	if !DB.Migrator().HasTable(&models.Container{}) {
		return
	}
	if !DB.Migrator().HasColumn(&models.Container{}, "memory_swap") {
		return
	}

	types, err := DB.Migrator().ColumnTypes(&models.Container{})
	if err != nil {
		return
	}

	isBool := false
	for _, t := range types {
		if t.Name() != "memory_swap" {
			continue
		}
		dt := strings.ToUpper(t.DatabaseTypeName())
		if strings.Contains(dt, "BOOL") || strings.HasPrefix(dt, "TINYINT") || dt == "NUMERIC" {
			isBool = true
		}
		break
	}
	if !isBool {
		return
	}

	switch DB.Dialector.Name() {
	case "mysql":
		if err := DB.Exec("UPDATE containers SET memory_swap = CASE WHEN memory_swap <> 0 THEN 128 ELSE 0 END").Error; err != nil {
			fmt.Printf("迁移 memory_swap 数据失败 (mysql): %v\n", err)
			return
		}
		if err := DB.Exec("ALTER TABLE containers MODIFY COLUMN memory_swap BIGINT NOT NULL DEFAULT 0").Error; err != nil {
			fmt.Printf("迁移 memory_swap 列失败 (mysql): %v\n", err)
		}
	case "postgres":
		if err := DB.Exec("ALTER TABLE containers ALTER COLUMN memory_swap TYPE BIGINT USING (CASE WHEN memory_swap THEN 128 ELSE 0 END)").Error; err != nil {
			fmt.Printf("迁移 memory_swap 列失败 (postgres): %v\n", err)
			return
		}
		if err := DB.Exec("ALTER TABLE containers ALTER COLUMN memory_swap SET DEFAULT 0").Error; err != nil {
			fmt.Printf("设置 memory_swap 默认值失败 (postgres): %v\n", err)
		}
	default:
		if DB.Migrator().HasColumn(&models.Container{}, "memory_swap_new") {
			_ = DB.Migrator().DropColumn(&models.Container{}, "memory_swap_new")
		}
		if err := DB.Exec("ALTER TABLE containers ADD COLUMN `memory_swap_new` INTEGER NOT NULL DEFAULT 0").Error; err != nil {
			fmt.Printf("迁移 memory_swap 列失败 (sqlite add): %v\n", err)
			return
		}
		if err := DB.Exec("UPDATE containers SET memory_swap_new = CASE WHEN memory_swap <> 0 THEN 128 ELSE 0 END").Error; err != nil {
			fmt.Printf("迁移 memory_swap 数据失败 (sqlite): %v\n", err)
			return
		}
		if err := DB.Exec("ALTER TABLE containers DROP COLUMN memory_swap").Error; err != nil {
			fmt.Printf("迁移 memory_swap 列失败 (sqlite drop): %v\n", err)
			return
		}
		if err := DB.Exec("ALTER TABLE containers RENAME COLUMN memory_swap_new TO memory_swap").Error; err != nil {
			fmt.Printf("迁移 memory_swap 列失败 (sqlite rename): %v\n", err)
		}
	}
}

// ensureFirewallSettings 维护 firewall_settings 表结构。
//
// 结构不匹配（缺少新 JSON 列或仍存在旧列）时直接重建表。由于不迁移旧数据，
// 这样可以完全避开旧表 DDL 解析、逐列 ALTER/DROP 的兼容性问题。
func ensureFirewallSettings() {
	m := DB.Migrator()
	if m.HasTable(&models.FirewallSettings{}) && !firewallSettingsSchemaCurrent(m) {
		fmt.Printf("firewall_settings 表结构已变化，重建表（旧配置不迁移）\n")
		if err := m.DropTable(&models.FirewallSettings{}); err != nil {
			fmt.Printf("删除旧 firewall_settings 表失败: %v\n", err)
			return
		}
	}
	if !m.HasTable(&models.FirewallSettings{}) {
		if err := m.CreateTable(&models.FirewallSettings{}); err != nil {
			fmt.Printf("创建 firewall_settings 表失败: %v\n", err)
			return
		}
	}
	initFirewallJSONColumns()
}

// migrateLockedToTrafficOver 将旧列 locked 的数据迁移到 traffic_over 并删除旧列。
func migrateLockedToTrafficOver() {
	if !DB.Migrator().HasColumn(&models.Container{}, "locked") {
		return
	}
	if !DB.Migrator().HasColumn(&models.Container{}, "traffic_over") {
		fmt.Printf("traffic_over 列不存在，跳过 locked 迁移\n")
		return
	}

	if err := DB.Exec("UPDATE containers SET traffic_over = locked").Error; err != nil {
		fmt.Printf("迁移 locked -> traffic_over 失败: %v\n", err)
		return
	}

	if err := DB.Exec("ALTER TABLE containers DROP COLUMN locked").Error; err != nil {
		fmt.Printf("删除旧列 locked 失败: %v\n", err)
	}
}

func dropLegacyColumns() {
	legacy := []string{"cpu_usage", "memory_usage", "disk_usage", "traffic_usage_raw"}
	for _, col := range legacy {
		if DB.Migrator().HasColumn(&models.Container{}, col) {
			if err := DB.Migrator().DropColumn(&models.Container{}, col); err != nil {
				fmt.Printf("删除 containers.%s 旧列失败: %v\n", col, err)
			}
		}
	}
}
