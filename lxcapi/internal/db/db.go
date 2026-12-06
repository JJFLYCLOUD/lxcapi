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

	// firewall_settings 使用独立的建表/补列逻辑，不交给 AutoMigrate。
	// 原因：该表 block_process_names 的默认值含 "|"，GORM 的 SQLite 迁移器
	// 会把它误判为引号，导致其后的列在 ALTER 时无法解析。详见 ensureFirewallSettings。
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
	} else {
		ensureFirewallSettings()
	}

	if err := DB.AutoMigrate(migrateModels...); err != nil {
		return err
	}

	// 单行 JSON 配置列在旧库中可能为 NULL，统一初始化为空值。
	migrateFirewallJSONDefaults()
	// 旧的 enable_process_block 单开关迁移为 IPv4/IPv6 独立开关。
	migrateProcessBlockFamily()
	// 一次性调整历史默认值（FET 封锁时长 2 分钟 → 60 分钟）。
	migrateFirewallDefaults()
	migrateLockedToTrafficOver()
	dropLegacyColumns()
	return nil
}

// migrateFirewallJSONDefaults 将新增的单行 JSON 列中的 NULL 初始化为空值，
// 避免 GORM 扫描 NULL 到 string 失败。幂等。
func migrateFirewallJSONDefaults() {
	if !DB.Migrator().HasTable(&models.FirewallSettings{}) {
		return
	}
	updates := []string{
		"UPDATE firewall_settings SET domain_routes_json = '[]' WHERE domain_routes_json IS NULL OR domain_routes_json = ''",
		"UPDATE firewall_settings SET blocked_cidrs_json = '[]' WHERE blocked_cidrs_json IS NULL OR blocked_cidrs_json = ''",
		"UPDATE firewall_settings SET dns_blacklist = '' WHERE dns_blacklist IS NULL",
		"UPDATE firewall_settings SET cnip_v4_url = '' WHERE cnip_v4_url IS NULL",
		"UPDATE firewall_settings SET cnip_v6_url = '' WHERE cnip_v6_url IS NULL",
	}
	for _, q := range updates {
		if err := DB.Exec(q).Error; err != nil {
			fmt.Printf("初始化防火墙 JSON 配置列失败: %v\n", err)
			return
		}
	}
}

// migrateProcessBlockFamily 把旧的单开关 enable_process_block 迁移为
// enable_process_block_v4 / enable_process_block_v6。幂等：
// 迁移后旧字段会被置回 false，因此不会重复覆盖用户后来的配置。
func migrateProcessBlockFamily() {
	if !DB.Migrator().HasTable(&models.FirewallSettings{}) {
		return
	}
	var s models.FirewallSettings
	if err := DB.First(&s).Error; err != nil {
		return
	}
	if !s.EnableProcessBlock {
		return
	}

	updates := map[string]interface{}{"enable_process_block": false}
	// 只有两个新开关都未设置时才认为是旧配置，迁移为双栈开启；
	// 否则说明新字段已经被使用过，只清理旧字段。
	if !s.EnableProcessBlockV4 && !s.EnableProcessBlockV6 {
		updates["enable_process_block_v4"] = true
		updates["enable_process_block_v6"] = true
	}
	if err := DB.Model(&models.FirewallSettings{}).Where("id = ?", s.ID).Updates(updates).Error; err != nil {
		fmt.Printf("迁移进程封锁地址族开关失败: %v\n", err)
	}
}

// migrateFirewallDefaults 一次性更新历史默认值。
// v0 -> v1：FET 封锁时长旧默认 2 分钟改为 60 分钟。
// 只处理仍是旧默认值 2 的记录，用户显式设置的其他值保持不变。
func migrateFirewallDefaults() {
	if !DB.Migrator().HasTable(&models.FirewallSettings{}) {
		return
	}
	var s models.FirewallSettings
	if err := DB.First(&s).Error; err != nil {
		return
	}
	if s.SettingsVersion >= 1 {
		return
	}
	updates := map[string]interface{}{"settings_version": 1}
	if s.FETBlockMinutes == 2 {
		updates["fet_block_minutes"] = 60
	}
	if err := DB.Model(&models.FirewallSettings{}).Where("id = ?", s.ID).Updates(updates).Error; err != nil {
		fmt.Printf("迁移防火墙默认值失败: %v\n", err)
	}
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

// ensureFirewallSettings 为 SQLite 独立维护 firewall_settings 表结构。
//
// 该表不能交给 AutoMigrate：block_process_names 的默认值形如 "xrayr|v2bx|..."，
// GORM 的 SQLite 迁移器解析建表 DDL 时会把 "|" 误当作引号分隔符，导致其后
// 声明的列被吞并；一旦需要 ALTER 这些列（如 process_scan_interval），就会报
// "field `process_scan_interval` not found in origin ddl"。
//
// 这里用 PRAGMA + ALTER 做幂等的建表与补列，全程不解析 DDL。
func ensureFirewallSettings() {
	m := DB.Migrator()
	if !m.HasTable(&models.FirewallSettings{}) {
		if err := m.CreateTable(&models.FirewallSettings{}); err != nil {
			fmt.Printf("创建 firewall_settings 表失败: %v\n", err)
		}
		return
	}

	// 补齐历史版本缺失的列（AddColumn 直接执行 ALTER，不解析 DDL）。
	// 遍历模型字段而非硬编码，后续新增字段也能自动补齐。
	stmt := &gorm.Statement{DB: DB}
	if err := stmt.Parse(&models.FirewallSettings{}); err != nil {
		fmt.Printf("解析 firewall_settings 模型失败: %v\n", err)
		return
	}
	for _, name := range stmt.Schema.DBNames {
		if !m.HasColumn(&models.FirewallSettings{}, name) {
			if err := m.AddColumn(&models.FirewallSettings{}, name); err != nil {
				fmt.Printf("补充 firewall_settings.%s 列失败: %v\n", name, err)
			}
		}
	}

	migrateFirewallJSONDefaults()

	// process_scan_interval 若定义与模型不一致（无默认值/默认值非 60/可空），
	// 重建该列以匹配 integer NOT NULL DEFAULT 60。
	type pragmaColumn struct {
		Name      string
		Type      string
		NotNull   int
		DfltValue sql.NullString
	}
	var cols []pragmaColumn
	if err := DB.Raw("PRAGMA table_info(firewall_settings)").Scan(&cols).Error; err != nil {
		return
	}

	var existing *pragmaColumn
	for i := range cols {
		if cols[i].Name == "process_scan_interval" {
			existing = &cols[i]
			break
		}
	}
	if existing == nil {
		return
	}

	const def = "60"
	isInt := strings.Contains(strings.ToUpper(existing.Type), "INT")
	isDefault := strings.Trim(existing.DfltValue.String, "'\"") == def
	if existing.NotNull == 1 && isInt && isDefault {
		return
	}

	// SQLite 无法直接修改列默认值：新增正确列 → 拷数据 → 删旧列 → 改名
	if m.HasColumn(&models.FirewallSettings{}, "process_scan_interval_new") {
		_ = DB.Exec("ALTER TABLE firewall_settings DROP COLUMN `process_scan_interval_new`").Error
	}
	if err := DB.Exec("ALTER TABLE firewall_settings ADD COLUMN `process_scan_interval_new` INTEGER NOT NULL DEFAULT " + def).Error; err != nil {
		fmt.Printf("迁移 firewall_settings.process_scan_interval 失败 (add new): %v\n", err)
		return
	}
	if err := DB.Exec("UPDATE firewall_settings SET `process_scan_interval_new` = CASE WHEN `process_scan_interval` > 0 THEN `process_scan_interval` ELSE " + def + " END").Error; err != nil {
		fmt.Printf("迁移 firewall_settings.process_scan_interval 失败 (copy): %v\n", err)
		return
	}
	if err := DB.Exec("ALTER TABLE firewall_settings DROP COLUMN `process_scan_interval`").Error; err != nil {
		fmt.Printf("迁移 firewall_settings.process_scan_interval 失败 (drop): %v\n", err)
		return
	}
	if err := DB.Exec("ALTER TABLE firewall_settings RENAME COLUMN `process_scan_interval_new` TO `process_scan_interval`").Error; err != nil {
		fmt.Printf("迁移 firewall_settings.process_scan_interval 失败 (rename): %v\n", err)
	}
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
