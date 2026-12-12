package model

import (
	"encoding/json"
	"testing"
)

func TestMoneyJSONUsesYuanAndStoresCents(t *testing.T) {
	var v struct {
		Price Money `json:"price"`
	}
	if err := json.Unmarshal([]byte(`{"price":"12.34"}`), &v); err != nil {
		t.Fatal(err)
	}
	if v.Price != Money(1234) {
		t.Fatalf("price=%d, want 1234 cents", v.Price)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"price":12.34}` {
		t.Fatalf("money JSON=%s", raw)
	}
	if err := json.Unmarshal([]byte(`{"price":9.9}`), &v); err != nil {
		t.Fatal(err)
	}
	if v.Price != Money(990) {
		t.Fatalf("price=%d, want 990 cents", v.Price)
	}
}
