package master

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func TestMergeDomainSettingsJSONPreservesOmittedFields(t *testing.T) {
	st := model.DefaultDomainSettings()
	st.BrowserTTL = 120
	raw := map[string]json.RawMessage{"status_ttl": json.RawMessage(`30`)}
	if err := mergeDomainSettingsJSON(&st, raw); err != nil {
		t.Fatal(err)
	}
	if st.BrowserTTL != 120 || st.StatusTTL != 30 {
		t.Fatalf("merge result wrong: browser_ttl=%d status_ttl=%d", st.BrowserTTL, st.StatusTTL)
	}
}

func TestMergeDomainSettingsJSONRejectsUnknownFields(t *testing.T) {
	st := model.DefaultDomainSettings()
	raw := map[string]json.RawMessage{
		"browser_ttl": json.RawMessage(`60`),
		"typo_field":  json.RawMessage(`1`),
	}
	if err := mergeDomainSettingsJSON(&st, raw); err == nil {
		t.Fatal("unknown settings field should be rejected")
	}
}

func TestBuiltinAdminChangePasswordHasClearError(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password",
		strings.NewReader(`{"old_password":"x","new_password":"123456"}`))
	req = req.WithContext(context.WithValue(req.Context(), userContextKey,
		authUser{ID: 0, Username: "builtin-admin", Role: roleAdmin}))
	rec := httptest.NewRecorder()
	s.changePassword(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "内置管理员令牌不支持修改密码") {
		t.Fatalf("unexpected error body: %s", rec.Body.String())
	}
}

func TestSettingsPassthroughMerge(t *testing.T) {
	st := model.DefaultDomainSettings()
	raw := map[string]json.RawMessage{"passthrough": json.RawMessage(`true`)}
	if err := mergeDomainSettingsJSON(&st, raw); err != nil {
		t.Fatal(err)
	}
	if !st.Passthrough {
		t.Fatal("passthrough should be updated from JSON")
	}
}

func TestSettingsUpsertPlaceholderCount(t *testing.T) {
	q := settingsUpsertQuery()
	args := settingsArgs(1, model.DefaultDomainSettings(), []byte(`{}`), []byte(`{}`))
	if got := strings.Count(q, "?"); got != len(args) {
		t.Fatalf("settings upsert placeholders=%d, args=%d", got, len(args))
	}
}

type settingsMappingScanner struct{}

func (settingsMappingScanner) Scan(dest ...any) error {
	if len(dest) != 36 {
		return fmt.Errorf("unexpected settings column count: %d", len(dest))
	}
	if b, ok := dest[5].(*bool); ok {
		*b = true
	}
	return nil
}

func TestSettingsColumnsMapPassthrough(t *testing.T) {
	st, err := scanSettings(settingsMappingScanner{})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Passthrough {
		t.Fatal("passthrough column was not scanned into DomainSettings")
	}
	args := settingsArgs(1, model.DomainSettings{Passthrough: true}, []byte(`{}`), []byte(`{}`))
	if got, ok := args[6].(bool); !ok || !got {
		t.Fatalf("settingsArgs passthrough position is wrong: %#v", args[6])
	}
}
