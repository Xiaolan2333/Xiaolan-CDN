package master

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// GetMeta 读取 meta 配置项。
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, "SELECT meta_value FROM sys_meta WHERE meta_key=?", key).Scan(&value)
	return value, err
}

// SetMeta 写入 meta 配置项。
func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sys_meta (meta_key, meta_value) VALUES (?,?)
		ON DUPLICATE KEY UPDATE meta_value=VALUES(meta_value)`, key, value)
	return err
}

// BumpConfigVersion 供需要立即下发配置的调用方使用（定义见 acme.go）。

// PutPanelAsset 保存面板静态资源（如自定义 favicon）的二进制内容。
func (s *Store) PutPanelAsset(ctx context.Context, key, contentType string, data []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO panel_assets (asset_key, content_type, data) VALUES (?,?,?)
		ON DUPLICATE KEY UPDATE content_type=VALUES(content_type), data=VALUES(data)`, key, contentType, data)
	return err
}

// GetPanelAsset 读取面板静态资源；不存在时返回 sql.ErrNoRows。
func (s *Store) GetPanelAsset(ctx context.Context, key string) (string, []byte, error) {
	var contentType string
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT content_type, data FROM panel_assets WHERE asset_key=?`, key).
		Scan(&contentType, &data)
	return contentType, data, err
}

// DeletePanelAsset 删除面板静态资源（用于恢复默认图标）。
func (s *Store) DeletePanelAsset(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM panel_assets WHERE asset_key=?`, key)
	return err
}

// EnsureDefaultPlan 首次启动时创建免费套餐。
func (s *Store) EnsureDefaultPlan(ctx context.Context) error {
	var count int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM billing_plans").Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO billing_plans
		(name, description, price_cents, duration_days, domain_limit, node_limit, rule_limit, traffic_limit_bytes, is_active)
		VALUES ('免费版', '免费套餐', 0, 36500, 3, 0, 10, 1073741824, 1)`)
	return err
}

// AssignDefaultPlan 为用户分配免费套餐。
func (s *Store) AssignDefaultPlan(ctx context.Context, userID int64) error {
	var freeID int64
	if err := s.db.QueryRowContext(ctx, "SELECT id FROM billing_plans ORDER BY price_cents ASC, id ASC LIMIT 1").Scan(&freeID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO billing_user_plans (user_id, plan_id, expires_at)
		VALUES (?,?,DATE_ADD(NOW(3), INTERVAL 36500 DAY))
		ON DUPLICATE KEY UPDATE plan_id=VALUES(plan_id), expires_at=VALUES(expires_at)`, userID, freeID)
	return err
}

func scanPlan(s scanner) (model.Plan, error) {
	var p model.Plan
	var priceCents int64
	err := s.Scan(&p.ID, &p.Name, &p.Description, &priceCents, &p.DurationDays,
		&p.DomainLimit, &p.NodeLimit, &p.RuleLimit, &p.TrafficLimitBytes, &p.Active)
	p.Price = model.Money(priceCents)
	return p, err
}

const planColumns = `id, name, description, price_cents, duration_days, domain_limit, node_limit, rule_limit, traffic_limit_bytes, is_active`

// ListPlans 返回套餐列表。
func (s *Store) ListPlans(ctx context.Context, activeOnly bool) ([]model.Plan, error) {
	query := "SELECT " + planColumns + " FROM billing_plans"
	if activeOnly {
		query += " WHERE is_active=1"
	}
	query += " ORDER BY price_cents ASC, id ASC"
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Plan
	for rows.Next() {
		p, err := scanPlan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetPlan 按 ID 查询套餐。
func (s *Store) GetPlan(ctx context.Context, id int64) (model.Plan, error) {
	return scanPlan(s.db.QueryRowContext(ctx, "SELECT "+planColumns+" FROM billing_plans WHERE id=?", id))
}

// CreatePlan 新建套餐。
func (s *Store) CreatePlan(ctx context.Context, p *model.Plan) error {
	res, err := s.db.ExecContext(ctx, `INSERT INTO billing_plans
		(name, description, price_cents, duration_days, domain_limit, node_limit, rule_limit, traffic_limit_bytes, is_active)
		VALUES (?,?,?,?,?,?,?,?,?)`, p.Name, p.Description, int64(p.Price), p.DurationDays,
		p.DomainLimit, p.NodeLimit, p.RuleLimit, p.TrafficLimitBytes, p.Active)
	if err != nil {
		return err
	}
	p.ID, err = res.LastInsertId()
	return err
}

// UpdatePlan 更新套餐。
func (s *Store) UpdatePlan(ctx context.Context, p *model.Plan) error {
	_, err := s.db.ExecContext(ctx, `UPDATE billing_plans SET name=?, description=?, price_cents=?, duration_days=?,
		domain_limit=?, node_limit=?, rule_limit=?, traffic_limit_bytes=?, is_active=? WHERE id=?`,
		p.Name, p.Description, int64(p.Price), p.DurationDays, p.DomainLimit, p.NodeLimit,
		p.RuleLimit, p.TrafficLimitBytes, p.Active, p.ID)
	return err
}

// DeletePlan 删除套餐。
func (s *Store) DeletePlan(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM billing_plans WHERE id=?", id)
	return err
}

// GetUserPlan 返回用户当前有效套餐及用量。
func (s *Store) GetUserPlan(ctx context.Context, userID int64) (model.UserPlan, error) {
	var out model.UserPlan
	var priceCents int64
	err := s.db.QueryRowContext(ctx, `SELECT p.id, p.name, p.description, p.price_cents, p.duration_days,
		p.domain_limit, p.node_limit, p.rule_limit, p.traffic_limit_bytes, p.is_active, up.expires_at
		FROM billing_user_plans up JOIN billing_plans p ON p.id=up.plan_id
		WHERE up.user_id=? AND up.expires_at > NOW(3)`, userID).Scan(
		&out.Plan.ID, &out.Plan.Name, &out.Plan.Description, &priceCents, &out.Plan.DurationDays,
		&out.Plan.DomainLimit, &out.Plan.NodeLimit, &out.Plan.RuleLimit,
		&out.Plan.TrafficLimitBytes, &out.Plan.Active, &out.ExpiresAt)
	out.Plan.Price = model.Money(priceCents)
	if err != nil {
		return out, err
	}
	// 套餐规则配额包含缓存规则与 CDN 规则两部分，两者需要累加。
	var cacheRules, cdnRules int64
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM cdn_domains WHERE owner_id=?", userID).Scan(&out.Usage.Domains)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cdn_cache_rules cr JOIN cdn_domains d ON d.id=cr.domain_id WHERE d.owner_id=?`, userID).Scan(&cacheRules)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cdn_rules er JOIN cdn_domains d ON d.id=er.domain_id WHERE d.owner_id=?`, userID).Scan(&cdnRules)
	out.Usage.Rules = cacheRules + cdnRules
	// 节点由管理员统一纳管，用户不独占节点；这里统计该用户域名实际引用的
	// 不同 L2 节点数，作为套餐 node_limit 的可计量口径（未引用则为 0）。
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT s.l2_node_id)
		FROM cdn_settings s JOIN cdn_domains d ON d.id=s.domain_id
		WHERE d.owner_id=? AND s.l2_enabled=1 AND s.l2_node_id<>''`, userID).Scan(&out.Usage.Nodes)
	return out, nil
}

// ActivatePlan 激活用户套餐。
func (s *Store) ActivatePlan(ctx context.Context, userID, planID int64) error {
	p, err := s.GetPlan(ctx, planID)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO billing_user_plans (user_id, plan_id, expires_at)
		VALUES (?,?,DATE_ADD(NOW(3), INTERVAL ? DAY))
		ON DUPLICATE KEY UPDATE plan_id=VALUES(plan_id), expires_at=VALUES(expires_at)`,
		userID, planID, p.DurationDays)
	return err
}

// CreateOrder 创建订单；kind 为 plan（购买套餐）或 recharge（充值余额）。
func (s *Store) CreateOrder(ctx context.Context, userID, planID int64, amount model.Money, tradeNo, payType, kind, mode string) (int64, error) {
	if kind == "" {
		kind = "plan"
	}
	if mode == "" {
		mode = "new"
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO billing_orders (user_id, plan_id, amount_cents, out_trade_no, pay_type, kind, mode)
		VALUES (?,?,?,?,?,?,?)`, userID, planID, int64(amount), tradeNo, payType, kind, mode)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func scanOrder(s scanner) (model.Order, error) {
	var o model.Order
	var paid sql.NullTime
	var amountCents int64
	err := s.Scan(&o.ID, &o.UserID, &o.PlanID, &o.PlanName, &amountCents, &o.Status,
		&o.OutTradeNo, &o.TradeNo, &o.PayType, &o.Kind, &o.Mode, &o.CreatedAt, &paid)
	o.Amount = model.Money(amountCents)
	if paid.Valid {
		o.PaidAt = paid.Time
	}
	return o, err
}

const orderColumns = `o.id, o.user_id, o.plan_id, COALESCE(p.name, '余额充值'), o.amount_cents, o.status, o.out_trade_no, o.trade_no, o.pay_type, o.kind, o.mode, o.created_at, o.paid_at`

// GetOrderByTradeNo 按商户订单号查询订单。
func (s *Store) GetOrderByTradeNo(ctx context.Context, tradeNo string) (model.Order, error) {
	return scanOrder(s.db.QueryRowContext(ctx, `SELECT `+orderColumns+` FROM billing_orders o
		LEFT JOIN billing_plans p ON p.id=o.plan_id WHERE o.out_trade_no=?`, tradeNo))
}

// MarkOrderPaid 标记订单已支付：套餐订单激活套餐，充值订单增加余额。
func (s *Store) MarkOrderPaid(ctx context.Context, tradeNo, thirdPartyNo string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var userID, planID int64
	var status, kind, mode string
	var amountCents int64
	if err := tx.QueryRowContext(ctx, "SELECT user_id, plan_id, status, kind, mode, amount_cents FROM billing_orders WHERE out_trade_no=? FOR UPDATE", tradeNo).Scan(&userID, &planID, &status, &kind, &mode, &amountCents); err != nil {
		return err
	}
	amount := model.Money(amountCents)
	if status == "paid" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE billing_orders SET status='paid', trade_no=?, paid_at=NOW(3) WHERE out_trade_no=?`, thirdPartyNo, tradeNo); err != nil {
		return err
	}
	if kind == "recharge" {
		if err := addBalanceTx(ctx, tx, userID, amount, "recharge", "订单 "+tradeNo); err != nil {
			return err
		}
	} else {
		p, err := scanPlan(tx.QueryRowContext(ctx, "SELECT "+planColumns+" FROM billing_plans WHERE id=?", planID))
		if err != nil {
			return err
		}
		base := time.Now()
		if mode == "renew" || mode == "upgrade" {
			var current time.Time
			if err := tx.QueryRowContext(ctx, "SELECT expires_at FROM billing_user_plans WHERE user_id=?", userID).Scan(&current); err == nil && current.After(base) {
				base = current
			}
		}
		expiresAt := base.AddDate(0, 0, p.DurationDays)
		if _, err := tx.ExecContext(ctx, `INSERT INTO billing_user_plans (user_id, plan_id, expires_at)
			VALUES (?,?,?) ON DUPLICATE KEY UPDATE plan_id=VALUES(plan_id), expires_at=VALUES(expires_at)`,
			userID, planID, expiresAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PayOrderWithBalance 用余额支付套餐订单：创建订单、扣款、激活套餐在同一事务内完成，
// 避免出现「扣了钱但订单未支付」的中间状态。
func (s *Store) PayOrderWithBalance(ctx context.Context, userID, planID int64, amount model.Money, tradeNo, mode string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `INSERT INTO billing_orders (user_id, plan_id, amount_cents, out_trade_no, pay_type, kind, mode)
		VALUES (?,?,?,?,?,?,?)`, userID, planID, int64(amount), tradeNo, "balance", "plan", mode); err != nil {
		return err
	}
	if err := addBalanceTx(ctx, tx, userID, -amount, "pay", mode+" 套餐订单 "+tradeNo); err != nil {
		return err
	}
	p, err := scanPlan(tx.QueryRowContext(ctx, "SELECT "+planColumns+" FROM billing_plans WHERE id=?", planID))
	if err != nil {
		return err
	}
	base := time.Now()
	if mode == "renew" || mode == "upgrade" {
		var current time.Time
		if err := tx.QueryRowContext(ctx, "SELECT expires_at FROM billing_user_plans WHERE user_id=?", userID).Scan(&current); err == nil && current.After(base) {
			base = current
		}
	}
	expiresAt := base.AddDate(0, 0, p.DurationDays)
	if _, err := tx.ExecContext(ctx, `INSERT INTO billing_user_plans (user_id, plan_id, expires_at)
		VALUES (?,?,?) ON DUPLICATE KEY UPDATE plan_id=VALUES(plan_id), expires_at=VALUES(expires_at)`,
		userID, planID, expiresAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE billing_orders SET status='paid', trade_no='balance', paid_at=NOW(3) WHERE out_trade_no=?`, tradeNo); err != nil {
		return err
	}
	return tx.Commit()
}

// addBalanceTx 在事务内调整余额并记录流水。
func addBalanceTx(ctx context.Context, tx *sql.Tx, userID int64, amount model.Money, kind, remark string) error {
	var balanceCents int64
	if err := tx.QueryRowContext(ctx, "SELECT balance_cents FROM sys_users WHERE id=? FOR UPDATE", userID).Scan(&balanceCents); err != nil {
		return err
	}
	balance := model.Money(balanceCents) + amount
	if balance < 0 {
		return fmt.Errorf("余额不足")
	}
	if _, err := tx.ExecContext(ctx, "UPDATE sys_users SET balance_cents=? WHERE id=?", int64(balance), userID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO billing_balance_logs (user_id, amount_cents, balance_after_cents, kind, remark)
		VALUES (?,?,?,?,?)`, userID, int64(amount), int64(balance), kind, remark)
	return err
}

// AddBalance 调整余额并记录流水。
func (s *Store) AddBalance(ctx context.Context, userID int64, amount model.Money, kind, remark string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := addBalanceTx(ctx, tx, userID, amount, kind, remark); err != nil {
		return err
	}
	return tx.Commit()
}

// SetBalance 管理员设置用户余额（绝对值）。
func (s *Store) SetBalance(ctx context.Context, userID int64, balance model.Money, remark string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var currentCents int64
	if err := tx.QueryRowContext(ctx, "SELECT balance_cents FROM sys_users WHERE id=? FOR UPDATE", userID).Scan(&currentCents); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE sys_users SET balance_cents=? WHERE id=?", int64(balance), userID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO billing_balance_logs (user_id, amount_cents, balance_after_cents, kind, remark)
		VALUES (?,?,?,?,?)`, userID, int64(balance-model.Money(currentCents)), int64(balance), "admin", remark)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// GetBalance 查询用户余额。
func (s *Store) GetBalance(ctx context.Context, userID int64) (model.Money, error) {
	var balanceCents int64
	err := s.db.QueryRowContext(ctx, "SELECT balance_cents FROM sys_users WHERE id=?", userID).Scan(&balanceCents)
	return model.Money(balanceCents), err
}

// BalanceLogs 返回余额流水。
func (s *Store) BalanceLogs(ctx context.Context, userID int64, limit int) ([]model.BalanceLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, amount_cents, balance_after_cents, kind, remark, created_at
		FROM billing_balance_logs WHERE user_id=? ORDER BY id DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.BalanceLog
	for rows.Next() {
		var l model.BalanceLog
		var amountCents, balanceAfterCents int64
		if err := rows.Scan(&l.ID, &amountCents, &balanceAfterCents, &l.Kind, &l.Remark, &l.CreatedAt); err != nil {
			return nil, err
		}
		l.Amount = model.Money(amountCents)
		l.BalanceAfter = model.Money(balanceAfterCents)
		out = append(out, l)
	}
	return out, rows.Err()
}

// SetUserPlan 管理员直接设置用户套餐与到期时间。
func (s *Store) SetUserPlan(ctx context.Context, userID, planID int64, expiresAt time.Time) error {
	if _, err := s.GetPlan(ctx, planID); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO billing_user_plans (user_id, plan_id, expires_at)
		VALUES (?,?,?) ON DUPLICATE KEY UPDATE plan_id=VALUES(plan_id), expires_at=VALUES(expires_at)`,
		userID, planID, expiresAt)
	return err
}

// ListOrders 返回订单列表；userID<=0 时返回全部。
func (s *Store) ListOrders(ctx context.Context, userID int64, limit int) ([]model.Order, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `SELECT ` + orderColumns + ` FROM billing_orders o LEFT JOIN billing_plans p ON p.id=o.plan_id`
	var rows *sql.Rows
	var err error
	if userID > 0 {
		rows, err = s.db.QueryContext(ctx, query+" WHERE o.user_id=? ORDER BY o.id DESC LIMIT ?", userID, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, query+" ORDER BY o.id DESC LIMIT ?", limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Order
	for rows.Next() {
		o, err := scanOrder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}
