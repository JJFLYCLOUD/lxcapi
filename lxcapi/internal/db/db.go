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
	"strings"
	_ "modernc.org/sqlite"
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

	if err := DB.AutoMigrate(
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
		&models.FirewallSettings{},
		&models.DomainRoute{},
		&models.BlockedCIDR{},
	); err != nil {
		return err
	}

	migrateLockedToTrafficOver()
	dropLegacyColumns()
	return nil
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

