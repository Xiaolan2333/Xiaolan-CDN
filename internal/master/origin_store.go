package master

import (
	"context"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// ListOriginRoutes 返回域名的分路径回源规则。
func (s *Store) ListOriginRoutes(ctx context.Context, domainID int64) ([]model.OriginRoute, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, domain_id, path_pattern, origin, host_rewrite,
		path_rewrite, priority, enabled FROM cdn_origin_routes WHERE domain_id=?
		ORDER BY priority DESC, id ASC`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.OriginRoute
	for rows.Next() {
		var r model.OriginRoute
		if err := rows.Scan(&r.ID, &r.DomainID, &r.PathPattern, &r.Origin,
			&r.HostRewrite, &r.PathRewrite, &r.Priority, &r.Enabled); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateOriginRoute 新建分路径回源规则并递增配置版本。
func (s *Store) CreateOriginRoute(ctx context.Context, r *model.OriginRoute) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO cdn_origin_routes
		(domain_id, path_pattern, origin, host_rewrite, path_rewrite, priority, enabled)
		VALUES (?,?,?,?,?,?,?)`, r.DomainID, r.PathPattern, r.Origin,
		r.HostRewrite, r.PathRewrite, r.Priority, r.Enabled)
	if err != nil {
		return err
	}
	r.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// GetOriginRouteDomainID 返回规则所属域名。
func (s *Store) GetOriginRouteDomainID(ctx context.Context, id int64) (int64, error) {
	var domainID int64
	err := s.db.QueryRowContext(ctx, "SELECT domain_id FROM cdn_origin_routes WHERE id=?", id).Scan(&domainID)
	return domainID, err
}

// DeleteOriginRoute 删除分路径回源规则并递增配置版本。
func (s *Store) DeleteOriginRoute(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM cdn_origin_routes WHERE id=?", id); err != nil {
		return err
	}
	if _, err := s.bumpConfigVersion(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}
