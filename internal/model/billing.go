package model

import "time"

// Plan 是套餐定义。
type Plan struct {
	ID                int64   `json:"id"`
	Name              string  `json:"name"`
	Description       string  `json:"description"`
	Price             float64 `json:"price"`
	DurationDays      int     `json:"duration_days"`
	DomainLimit       int     `json:"domain_limit"`
	NodeLimit         int     `json:"node_limit"`
	RuleLimit         int     `json:"rule_limit"`
	TrafficLimitBytes int64   `json:"traffic_limit_bytes"`
	Active            bool    `json:"is_active"`
}

// UserPlan 是用户当前套餐。
type UserPlan struct {
	Plan      Plan      `json:"plan"`
	ExpiresAt time.Time `json:"expires_at"`
	Usage     struct {
		Domains int64 `json:"domains"`
		Rules   int64 `json:"rules"`
		Nodes   int64 `json:"nodes"`
	} `json:"usage"`
}

// Order 是套餐购买订单。
type Order struct {
	ID         int64     `json:"id"`
	UserID     int64     `json:"user_id"`
	PlanID     int64     `json:"plan_id"`
	PlanName   string    `json:"plan_name"`
	Amount     float64   `json:"amount"`
	Status     string    `json:"status"`
	OutTradeNo string    `json:"out_trade_no"`
	TradeNo    string    `json:"trade_no"`
	PayType    string    `json:"pay_type"`
	Kind       string    `json:"kind"`
	Mode       string    `json:"mode"`
	CreatedAt  time.Time `json:"created_at"`
	PaidAt     time.Time `json:"paid_at"`
}

// BalanceLog 是余额变动记录。
type BalanceLog struct {
	ID           int64     `json:"id"`
	Amount       float64   `json:"amount"`
	BalanceAfter float64   `json:"balance_after"`
	Kind         string    `json:"kind"`
	Remark       string    `json:"remark"`
	CreatedAt    time.Time `json:"created_at"`
}
