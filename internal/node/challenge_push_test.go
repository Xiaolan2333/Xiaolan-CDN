package node

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

// newChallengeTestAdmin 构造一个带日志缓冲的管理面处理器（不需要缓存）。
func newChallengeTestAdmin(t *testing.T) (*AdminHandler, *ConfigClient, *bytes.Buffer) {
	t.Helper()
	buf := &bytes.Buffer{}
	logger := log.New(buf, "", 0)
	cfg := config.Node{Token: "tok"}
	configs := NewConfigClient("n1", "tok", logger)
	a := NewAdminHandler(cfg, "n1", nil, configs, &Stats{}, nil, nil, logger)
	return a, configs, buf
}

// pushChallengeSnapshot 通过管理面 /config 接口推送一次含挑战的快照。
func pushChallengeSnapshot(t *testing.T, a *AdminHandler, version int64, challenges []model.ACMEChallenge) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(model.Snapshot{Version: version, ACMEChallenges: challenges})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/config", bytes.NewReader(raw))
	req.Header.Set("X-Node-Token", "tok")
	rec := httptest.NewRecorder()
	a.Handler().ServeHTTP(rec, req)
	return rec
}

// TestChallengeDeadlineUsesNodeClock 挑战截止时间必须由节点本地时钟起算：
// 报文里的绝对 ExpiresAt 不可信（可能来自时区错位的主控/数据库），
// 只有 ttl_seconds（相对时长）参与计算。
func TestChallengeDeadlineUsesNodeClock(t *testing.T) {
	a, configs, _ := newChallengeTestAdmin(t)
	// 故意给一个"8 小时时区错位"风格的过去绝对时间，验证它被本地起算覆盖。
	stale := time.Now().Add(-8 * time.Hour)
	rec := pushChallengeSnapshot(t, a, 1, []model.ACMEChallenge{{
		Token: "tok-1", Response: "answer", ExpiresAt: stale, TTLSeconds: 60,
	}})
	if rec.Code != http.StatusOK {
		t.Fatalf("推送应成功: %d %s", rec.Code, rec.Body.String())
	}

	snap := configs.Snapshot()
	if snap == nil || len(snap.ACMEChallenges) != 1 {
		t.Fatalf("快照应包含 1 个挑战: %+v", snap)
	}
	deadline := snap.ACMEChallenges[0].ExpiresAt
	// 期望 ≈ 本地 now+60s；过去 8 小时的绝对时间必须被覆盖。
	if delta := time.Until(deadline); delta < 55*time.Second || delta > 65*time.Second {
		t.Fatalf("截止时间应由节点时钟本地起算（期望 ~60s，实际 %.0fs）", delta.Seconds())
	}
	if _, ok := a.challengeResponse("tok-1"); !ok {
		t.Fatal("本地起算后挑战应有效")
	}
}

// TestChallengeFirstSeenWins 同一 token 周期性重推时不得续命：
// 保留最早的截止时间，避免挑战比签发窗口活得久。
func TestChallengeFirstSeenWins(t *testing.T) {
	a, configs, _ := newChallengeTestAdmin(t)

	pushChallengeSnapshot(t, a, 1, []model.ACMEChallenge{
		{Token: "tok-1", Response: "answer", TTLSeconds: 60},
	})
	first := configs.Snapshot().ACMEChallenges[0].ExpiresAt

	// 模拟 5 秒后的重推（更大的剩余时长）。
	time.Sleep(10 * time.Millisecond)
	pushChallengeSnapshot(t, a, 2, []model.ACMEChallenge{
		{Token: "tok-1", Response: "answer", TTLSeconds: 600},
	})

	got := configs.Snapshot().ACMEChallenges[0].ExpiresAt
	if !got.Equal(first) {
		t.Fatalf("重推不应续命：first=%v got=%v", first, got)
	}
}

// TestChallengeLegacyAbsoluteFallback 旧版主控不带 ttl_seconds 时，
// 退回使用报文里的绝对 ExpiresAt（兼容，不改变旧行为）。
func TestChallengeLegacyAbsoluteFallback(t *testing.T) {
	a, _, _ := newChallengeTestAdmin(t)

	future := time.Now().Add(time.Hour)
	pushChallengeSnapshot(t, a, 1, []model.ACMEChallenge{
		{Token: "tok-live", Response: "answer", ExpiresAt: future},                     // TTL=0：旧行为
		{Token: "tok-dead", Response: "answer", ExpiresAt: time.Now().Add(-time.Hour)}, // 已过期
	})
	if _, ok := a.challengeResponse("tok-live"); !ok {
		t.Fatal("旧主控的未过期绝对时间应保持有效")
	}
	if _, ok := a.challengeResponse("tok-dead"); ok {
		t.Fatal("旧主控的已过期绝对时间应判定失效")
	}
}

// TestConfigPushLogsChallengeCount 配置推送日志必须带挑战数量：
// 节点侧能看到挑战是否随快照到达，404 时排查有据可依。
func TestConfigPushLogsChallengeCount(t *testing.T) {
	a, _, logs := newChallengeTestAdmin(t)
	pushChallengeSnapshot(t, a, 1, []model.ACMEChallenge{
		{Token: "tok-1", Response: "answer", TTLSeconds: 60},
		{Token: "tok-2", Response: "answer", TTLSeconds: 60},
	})
	if !strings.Contains(logs.String(), "2 个 ACME 挑战") {
		t.Fatalf("推送日志应包含挑战数量: %s", logs.String())
	}
}
