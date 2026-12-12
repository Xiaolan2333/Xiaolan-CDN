package model

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Plan 是套餐定义。
type Money int64

func (m Money) YuanString() string {
	v := int64(m)
	if v == 0 {
		return "0"
	}
	sign := ""
	if v < 0 {
		sign = "-"
		v = -v
	}
	whole, frac := v/100, v%100
	if frac == 0 {
		return sign + strconv.FormatInt(whole, 10)
	}
	return sign + strconv.FormatInt(whole, 10) + "." + fmt.Sprintf("%02d", frac)
}

func (m Money) MarshalJSON() ([]byte, error) {
	return []byte(m.YuanString()), nil
}

func (m *Money) UnmarshalJSON(raw []byte) error {
	s := strings.TrimSpace(string(raw))
	if s == "null" || s == "" {
		*m = 0
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var err error
		s, err = strconv.Unquote(s)
		if err != nil {
			return fmt.Errorf("invalid money")
		}
	}
	v, err := ParseMoneyYuan(s)
	if err != nil {
		return err
	}
	*m = v
	return nil
}

func ParseMoneyYuan(raw string) (Money, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, errors.New("money is empty")
	}
	if strings.HasPrefix(raw, "+") {
		raw = raw[1:]
	}
	if strings.HasPrefix(raw, "-") || strings.Count(raw, ".") > 1 {
		return 0, errors.New("invalid money")
	}
	parts := strings.SplitN(raw, ".", 2)
	yuanPart := parts[0]
	if yuanPart == "" {
		yuanPart = "0"
	}
	frac := ""
	if len(parts) == 2 {
		frac = parts[1]
	}
	if len(frac) > 2 {
		frac = strings.TrimRight(frac, "0")
		if len(frac) > 2 {
			return 0, errors.New("too many decimal places")
		}
	}
	for len(frac) < 2 {
		frac += "0"
	}
	yuan, err := strconv.ParseInt(yuanPart, 10, 64)
	if err != nil || yuan < 0 {
		return 0, errors.New("invalid money")
	}
	cents, err := strconv.ParseInt(frac, 10, 64)
	if err != nil {
		return 0, errors.New("invalid money")
	}
	if yuan > (int64(^uint64(0)>>1)-cents)/100 {
		return 0, errors.New("money out of range")
	}
	return Money(yuan*100 + cents), nil
}

type Plan struct {
	ID                int64  `json:"id"`
	Name              string `json:"name"`
	Description       string `json:"description"`
	Price             Money  `json:"price"`
	DurationDays      int    `json:"duration_days"`
	DomainLimit       int    `json:"domain_limit"`
	NodeLimit         int    `json:"node_limit"`
	RuleLimit         int    `json:"rule_limit"`
	TrafficLimitBytes int64  `json:"traffic_limit_bytes"`
	Active            bool   `json:"is_active"`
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
	Amount     Money     `json:"amount"`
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
	Amount       Money     `json:"amount"`
	BalanceAfter Money     `json:"balance_after"`
	Kind         string    `json:"kind"`
	Remark       string    `json:"remark"`
	CreatedAt    time.Time `json:"created_at"`
}
