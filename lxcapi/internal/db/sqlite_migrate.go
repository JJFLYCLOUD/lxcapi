package db

import (
	"fmt"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// migrateSQLite 替代 GORM 自带的 SQLite AutoMigrate。
//
// GORM SQLite 驱动的 MigrateColumn 会因 uniqueIndex+size 字段误判类型不一致
// （FullDataTypeOf 为 "text unique" 而实际列为 "text"，再按 modernc 返回的
// MaxInt64 长度与 size 比较），从而调用 AlterColumn 重建整张表。
// 重建依赖正则解析原表 DDL，遇到旧库中未加反引号的列定义（例如历史
// ALTER TABLE 添加的 tasks.active_key）会直接报
// "field `xxx` not found in origin ddl"。
//
// 这里只做 SQLite 真正需要的迁移：
//   - 表不存在时建表；
//   - 表已存在时只补充缺失的列（ALTER TABLE ADD COLUMN）；
//   - 只创建缺失的索引。
//
// 不做列类型 ALTER / 整表重建，避免误判和重建带来的数据、索引风险。
func migrateSQLite(values ...interface{}) error {
	for _, value := range values {
		stmt := &gorm.Statement{DB: DB}
		if err := stmt.Parse(value); err != nil {
			return err
		}
		if stmt.Schema == nil {
			continue
		}

		m := DB.Migrator()
		table := stmt.Schema.Table

		if !m.HasTable(value) {
			if err := m.CreateTable(value); err != nil {
				return fmt.Errorf("创建表 %s 失败: %w", table, err)
			}
		} else {
			existing, err := sqliteTableColumns(table)
			if err != nil {
				return err
			}
			for _, field := range stmt.Schema.Fields {
				if field.DBName == "" || field.IgnoreMigration || existing[field.DBName] {
					continue
				}
				if err := addSQLiteColumn(table, field); err != nil {
					return err
				}
			}
		}

		for _, idx := range stmt.Schema.ParseIndexes() {
			if !m.HasIndex(value, idx.Name) {
				if err := m.CreateIndex(value, idx.Name); err != nil {
					return fmt.Errorf("创建索引 %s 失败: %w", idx.Name, err)
				}
			}
		}
	}
	return nil
}

// sqliteTableColumns 返回表的现有列名集合。
func sqliteTableColumns(table string) (map[string]bool, error) {
	quotedTable := strings.ReplaceAll(table, "`", "``")
	rows, err := DB.Raw(fmt.Sprintf("PRAGMA table_info(`%s`)", quotedTable)).Rows()
	if err != nil {
		return nil, fmt.Errorf("读取表 %s 结构失败: %w", table, err)
	}
	defer rows.Close()

	cols := make(map[string]bool)
	for rows.Next() {
		var (
			cid     int
			name    string
			ctype   string
			notnull int
			dflt    interface{}
			pk      int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, fmt.Errorf("读取表 %s 结构失败: %w", table, err)
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取表 %s 结构失败: %w", table, err)
	}
	return cols, nil
}

// addSQLiteColumn 给已有表补充缺失列。SQLite 不允许 ADD COLUMN 带 UNIQUE，
// 这里去掉 UNIQUE，唯一性由后续的 uniqueIndex 创建步骤保证。
func addSQLiteColumn(table string, field *schema.Field) error {
	dataType := DB.Migrator().FullDataTypeOf(field).SQL
	dataType = strings.TrimSuffix(strings.TrimSpace(dataType), " UNIQUE")

	sql := fmt.Sprintf(
		"ALTER TABLE `%s` ADD COLUMN `%s` %s",
		strings.ReplaceAll(table, "`", "``"),
		strings.ReplaceAll(field.DBName, "`", "``"),
		dataType,
	)
	if err := DB.Exec(sql).Error; err != nil {
		return fmt.Errorf("补充列 %s.%s 失败: %w", table, field.DBName, err)
	}
	return nil
}
