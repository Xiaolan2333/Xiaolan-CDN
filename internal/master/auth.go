package master

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

const (
	roleAdmin    = "admin"
	roleUser     = "user"
	sessionHours = 24
	pbkdf2Rounds = 120000
)

type contextKey string

const userContextKey contextKey = "auth-user"

// authUser 是当前请求的用户身份。
type authUser struct {
	ID       int64
	Username string
	Role     string
}

func (u authUser) IsAdmin() bool { return u.Role == roleAdmin }

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Rounds, 32)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(salt) + ":" + base64.StdEncoding.EncodeToString(key), nil
}

func verifyPassword(stored, password string) bool {
	parts := strings.SplitN(stored, ":", 2)
	if len(parts) != 2 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Rounds, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

func newSessionToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// authMiddleware 校验 Bearer 会话令牌；内置 admin_token 视为超级管理员。
func (s *Server) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if token != "" && equalSecret(token, s.setting().AdminToken) {
			ctx := context.WithValue(r.Context(), userContextKey, authUser{0, "builtin-admin", roleAdmin})
			next(w, r.WithContext(ctx))
			return
		}
		u, err := s.store.GetSessionUser(r.Context(), token)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "请先登录")
			return
		}
		ctx := context.WithValue(r.Context(), userContextKey, authUser{ID: u.ID, Username: u.Username, Role: u.Role})
		next(w, r.WithContext(ctx))
	}
}

func userFrom(r *http.Request) (authUser, bool) {
	u, ok := r.Context().Value(userContextKey).(authUser)
	return u, ok
}

func mustUser(r *http.Request) authUser {
	u, _ := userFrom(r)
	return u
}

// ownedDomainIDs 返回用户可见的域名 ID；管理员返回 nil 表示全部。
func (s *Server) ownedDomainIDs(ctx context.Context, u authUser) ([]int64, error) {
	if u.IsAdmin() {
		return nil, nil
	}
	return s.store.ListOwnedDomainIDs(ctx, u.ID)
}

// canAccessDomain 检查用户是否有权访问指定域名。
func (s *Server) canAccessDomain(r *http.Request, domainID int64) bool {
	u, ok := userFrom(r)
	if !ok {
		return false
	}
	if u.IsAdmin() {
		return true
	}
	ids, err := s.ownedDomainIDs(r.Context(), u)
	if err != nil {
		return false
	}
	for _, id := range ids {
		if id == domainID {
			return true
		}
	}
	return false
}

func forbidden(w http.ResponseWriter) {
	writeErr(w, http.StatusForbidden, "无权访问该站点")
}

// --- 认证接口 ---

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req model.LoginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.store.GetUserByUsername(r.Context(), req.Username)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !verifyPassword(u.PasswordHash, req.Password)) {
		writeErr(w, http.StatusUnauthorized, "账号或密码错误")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	token, err := newSessionToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.CreateSession(r.Context(), token, u.ID, sessionHours*time.Hour); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, model.LoginResponse{Token: token, User: u.User})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	header := r.Header.Get("Authorization")
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if token != "" && !equalSecret(token, s.setting().AdminToken) {
		_ = s.store.DeleteSession(r.Context(), token)
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) currentUser(w http.ResponseWriter, r *http.Request) {
	u, ok := userFrom(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "请先登录")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "username": u.Username, "role": u.Role,
	})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	u, ok := userFrom(r)
	if !ok {
		forbidden(w)
		return
	}
	// 内置管理员由 admin_token 登录，没有数据库密码字段，因此不支持此接口改密。
	if u.IsAdmin() && u.ID == 0 {
		writeErr(w, http.StatusForbidden, "内置管理员令牌不支持修改密码；请创建普通管理员账号后使用账号密码登录")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	full, err := s.store.GetUserByID(r.Context(), u.ID)
	if err != nil || !verifyPassword(full.PasswordHash, req.OldPassword) {
		writeErr(w, http.StatusUnauthorized, "原密码错误")
		return
	}
	if len(req.NewPassword) < 6 {
		writeErr(w, http.StatusBadRequest, "新密码至少 6 位")
		return
	}
	hash, err := hashPassword(req.NewPassword)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.UpdatePassword(r.Context(), u.ID, hash); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
