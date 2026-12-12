package master

import (
	"context"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// ListRedirectRules 返回站点的重定向规则，按添加顺序匹配。
func (s *Store) ListRedirectRules(ctx context.Context, domainID int64) ([]model.RedirectRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, domain_id, match_type, match_value,
target_url, status_code, keep_query, enabled FROM cdn_redirect_rules
WHERE domain_id=? ORDER BY id ASC`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.RedirectRule, 0)
	for rows.Next() {
		var rule model.RedirectRule
		if err := rows.Scan(&rule.ID, &rule.DomainID, &rule.MatchType, &rule.MatchValue,
			&rule.TargetURL, &rule.StatusCode, &rule.KeepQuery, &rule.Enabled); err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

// CreateRedirectRule 新建重定向规则并递增配置版本。
func (s *Store) CreateRedirectRule(ctx context.Context, rule *model.RedirectRule) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO cdn_redirect_rules
(domain_id, match_type, match_value, target_url, status_code, keep_query, enabled)
VALUES (?,?,?,?,?,?,?)`, rule.DomainID, rule.MatchType, rule.MatchValue,
		rule.TargetURL, rule.StatusCode, rule.KeepQuery, rule.Enabled)
	if err != nil {
		return err
	}
	rule.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// GetRedirectRuleDomainID 返回重定向规则所属域名。
func (s *Store) GetRedirectRuleDomainID(ctx context.Context, id int64) (int64, error) {
	var domainID int64
	err := s.db.QueryRowContext(ctx, "SELECT domain_id FROM cdn_redirect_rules WHERE id=?", id).Scan(&domainID)
	return domainID, err
}

// DeleteRedirectRule 删除重定向规则并递增配置版本。
func (s *Store) DeleteRedirectRule(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM cdn_redirect_rules WHERE id=?", id); err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}
