package master

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

type storedUser struct {
	model.User
	PasswordHash string
}

// EnsureDefaultAdmin 在首次启动时创建默认管理员账号。
func (s *Store) EnsureDefaultAdmin(ctx context.Context) error {
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sys_users").Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	hash, err := hashPassword("admin123")
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO sys_users (username, password_hash, role) VALUES ('admin', ?, 'admin')`, hash)
	return err
}

// CreateUser 新建用户。
func (s *Store) CreateUser(ctx context.Context, username, password, role string) (model.User, error) {
	var u model.User
	if role != roleAdmin {
		role = roleUser
	}
	hash, err := hashPassword(password)
	if err != nil {
		return u, err
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO sys_users (username, password_hash, role) VALUES (?,?,?)`, username, hash, role)
	if err != nil {
		return u, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return u, err
	}
	u.ID, u.Username, u.Role = id, username, role
	return u, nil
}

// ListUsers 返回全部用户。
func (s *Store) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, role, balance_cents, created_at FROM sys_users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.User
	for rows.Next() {
		var u model.User
		var balanceCents int64
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &balanceCents, &u.CreatedAt); err != nil {
			return nil, err
		}
		u.Balance = model.Money(balanceCents)
		out = append(out, u)
	}
	return out, rows.Err()
}

func scanUser(s scanner) (storedUser, error) {
	var u storedUser
	var balanceCents int64
	err := s.Scan(&u.ID, &u.Username, &u.Role, &u.PasswordHash, &balanceCents, &u.CreatedAt)
	u.Balance = model.Money(balanceCents)
	return u, err
}

// GetUserByUsername 按账号查询用户。
func (s *Store) GetUserByUsername(ctx context.Context, username string) (storedUser, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT id, username, role, password_hash, balance_cents, created_at FROM sys_users WHERE username=?`, username))
}

// GetUserByID 按 ID 查询用户。
func (s *Store) GetUserByID(ctx context.Context, id int64) (storedUser, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT id, username, role, password_hash, balance_cents, created_at FROM sys_users WHERE id=?`, id))
}

// UpdateUser 更新用户账号、角色与可选密码。
func (s *Store) UpdateUser(ctx context.Context, id int64, username, role, passwordHash string) error {
	if role != roleAdmin {
		role = roleUser
	}
	if passwordHash == "" {
		_, err := s.db.ExecContext(ctx, "UPDATE sys_users SET username=?, role=? WHERE id=?", username, role, id)
		return err
	}
	_, err := s.db.ExecContext(ctx, "UPDATE sys_users SET username=?, role=?, password_hash=? WHERE id=?",
		username, role, passwordHash, id)
	if err == nil {
		_, err = s.db.ExecContext(ctx, "DELETE FROM sys_sessions WHERE user_id=?", id)
	}
	return err
}

// UpdatePassword 修改用户密码。
func (s *Store) UpdatePassword(ctx context.Context, id int64, hash string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE sys_users SET password_hash=? WHERE id=?", hash, id)
	return err
}

// UpdateRole 修改用户角色。
func (s *Store) UpdateRole(ctx context.Context, id int64, role string) error {
	if role != roleAdmin {
		role = roleUser
	}
	_, err := s.db.ExecContext(ctx, "UPDATE sys_users SET role=? WHERE id=?", role, id)
	return err
}

// DeleteUser 删除用户并清理其会话与域名归属。
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM sys_sessions WHERE user_id=?", id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE cdn_domains SET owner_id=0 WHERE owner_id=?", id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM sys_users WHERE id=?", id); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateSession 创建登录会话。
func (s *Store) CreateSession(ctx context.Context, token string, userID int64, ttl time.Duration) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sys_sessions (token, user_id, expires_at) VALUES (?,?,?)`,
		token, userID, time.Now().Add(ttl))
	return err
}

// GetSessionUser 根据会话令牌查询有效用户。
func (s *Store) GetSessionUser(ctx context.Context, token string) (model.User, error) {
	var u model.User
	err := s.db.QueryRowContext(ctx, `SELECT u.id, u.username, u.role, u.created_at
		FROM sys_sessions s JOIN sys_users u ON u.id=s.user_id
		WHERE s.token=? AND s.expires_at > NOW(3)`, token).Scan(&u.ID, &u.Username, &u.Role, &u.CreatedAt)
	return u, err
}

// DeleteSession 删除会话。
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sys_sessions WHERE token=?", token)
	return err
}

// CleanupSessions 清理过期会话。
func (s *Store) CleanupSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM sys_sessions WHERE expires_at < NOW(3)")
	return err
}

// ListOwnedDomainIDs 返回用户拥有的域名 ID。
func (s *Store) ListOwnedDomainIDs(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id FROM cdn_domains WHERE owner_id=?", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListDomainsForUser 返回用户可见的域名。
func (s *Store) ListDomainsForUser(ctx context.Context, userID int64, isAdmin bool) ([]model.Domain, error) {
	query := `SELECT id, owner_id, name, origin, default_ttl, enabled, created_at, updated_at FROM cdn_domains`
	var rows *sql.Rows
	var err error
	if isAdmin {
		rows, err = s.db.QueryContext(ctx, query+" ORDER BY id")
	} else {
		rows, err = s.db.QueryContext(ctx, query+" WHERE owner_id=? ORDER BY id", userID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// AggregateStatsByDomains 从访问日志按域名汇总指标（供普通用户使用）。
func (s *Store) AggregateStatsByDomains(ctx context.Context, domainIDs []int64, from, to time.Time) (model.NodeStats, error) {
	var out model.NodeStats
	if len(domainIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(domainIDs))
	args := make([]any, 0, len(domainIDs)+2)
	for i, id := range domainIDs {
		placeholders[i] = "?"
		args = append(args, id)
	}
	args = append(args, from, to)
	query := fmt.Sprintf(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN cache='HIT' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN cache='MISS' THEN 1 ELSE 0 END),0), COALESCE(SUM(bytes),0)
		FROM cdn_access_logs WHERE domain IN (
		SELECT name FROM cdn_domains WHERE id IN (%s)) AND ts BETWEEN ? AND ?`, strings.Join(placeholders, ","))
	err := s.db.QueryRowContext(ctx, query, args...).Scan(&out.Requests, &out.Hits, &out.Misses, &out.BytesSent)
	return out, err
}
