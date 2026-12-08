// Command node 是 CDN CDN 节点：本地缓存 + 回源 + 心跳 + 管理接口。
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/node"
)

func main() {
	configPath := flag.String("config", "configs/node.json", "节点配置文件路径")
	flag.Parse()

	logger := log.New(os.Stdout, "[node] ", log.LstdFlags|log.Lshortfile)
	cfg, err := config.LoadNode(*configPath)
	if err != nil {
		logger.Fatalf("加载配置失败: %v", err)
	}
	node.MarkNodeStarted()
	nodeID, err := node.LoadOrCreateNodeID(cfg.DataDir, cfg.ID)
	if err != nil {
		logger.Fatalf("生成节点 ID 失败: %v", err)
	}

	cache, err := node.NewCache(filepath.Join(cfg.DataDir, "cache"), cfg.MaxCacheMB<<20, logger)
	if err != nil {
		logger.Fatalf("初始化缓存失败: %v", err)
	}
	// 记录本地的单文件上限作为回落值：主控把该项设为 0 时使用它。
	cache.SetLocalObjectLimit(cfg.MaxObjectMB << 20)
	if cfg.Token == "" {
		logger.Fatal("未设置节点令牌，请在配置文件 token 字段或环境变量 CDN_NODE_TOKEN 中提供")
	}
	configs := node.NewConfigClient(nodeID, cfg.Token, logger)
	// 本地配置快照：重启后即使主控不可达也能继续按上次配置服务。
	configs.SetCachePath(filepath.Join(cfg.DataDir, "config.json"))
	stats := &node.Stats{}
	dataHandler := node.NewHandler(cfg, nodeID, cache, configs, stats, logger)
	agent := node.NewAgent(cfg, nodeID, configs, cache, stats,
		dataHandler.LogCollector(), dataHandler.UsageTracker(), logger)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startCtx, startCancel := context.WithTimeout(ctx, 15*time.Second)
	if err := agent.Start(startCtx); err != nil {
		startCancel()
		logger.Fatalf("启动失败: %v", err)
	}
	startCancel()

	adminHandler := node.NewAdminHandler(cfg, nodeID, cache, configs, stats,
		dataHandler.LogCollector(), dataHandler.UsageTracker(), logger).Handler()
	rootMux := http.NewServeMux()
	rootMux.Handle("/", dataHandler)
	dataServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           rootMux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// 管理面：默认与数据面同端口（/_admin/ 前缀）；配置独立 admin_port 时
	// 管理接口只在该端口暴露，数据面不再提供 /_admin/ 路由。
	adminOnly := cfg.AdminListenAddr != "" && cfg.AdminListenAddr != cfg.ListenAddr
	if !adminOnly {
		rootMux.Handle("/_admin/", http.StripPrefix("/_admin", adminHandler))
	}
	adminMux := http.NewServeMux()
	adminMux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 管理端口同时支持带 /_admin/ 前缀与不带前缀两种访问方式；
		// 不能用 StripPrefix 直接处理 "/"，因为对 "/healthz" 会剥成 "healthz"（缺少前导斜杠）。
		r2 := r.Clone(r.Context())
		r2.URL.Path = strings.TrimPrefix(r.URL.Path, "/_admin")
		if r2.URL.Path == "" {
			r2.URL.Path = "/"
		}
		adminHandler.ServeHTTP(w, r2)
	}))
	adminMux.Handle("/_admin/", http.StripPrefix("/_admin", adminHandler))
	adminServer := &http.Server{
		Addr:              cfg.AdminListenAddr,
		Handler:           adminMux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	certLoader, err := node.NewCertLoader(configs, "", "")
	if err != nil {
		logger.Fatalf("初始化证书加载器失败: %v", err)
	}
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		GetCertificate:     certLoader.GetCertificate,
		GetConfigForClient: certLoader.GetConfigForClient,
	}
	httpsServer := &http.Server{
		Addr: cfg.HTTPSAddr, Handler: rootMux, TLSConfig: tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
	}
	// HTTP/3 默认开启。
	h3Server := &http3.Server{
		Addr: cfg.HTTPSAddr, Handler: rootMux, TLSConfig: tlsConfig,
	}

	errCh := make(chan error, 4)
	go func() {
		if adminOnly {
			logger.Printf("节点数据面已启动，监听 %s", cfg.ListenAddr)
		} else {
			logger.Printf("节点已启动，监听 %s（管理接口 /_admin/）", cfg.ListenAddr)
		}
		if err := dataServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if adminOnly {
		go func() {
			logger.Printf("节点管理面已启动，监听 %s", cfg.AdminListenAddr)
			if err := adminServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}
	go func() {
		logger.Printf("HTTPS 已启动，监听 %s", cfg.HTTPSAddr)
		if err := httpsServer.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if h3Server != nil {
		go func() {
			logger.Printf("HTTP/3 已启动，监听 UDP %s", cfg.HTTPSAddr)
			if err := h3Server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}
	go agent.Run(ctx)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		logger.Printf("收到信号 %s，正在关闭", sig)
	case err := <-errCh:
		logger.Printf("HTTP 服务异常: %v", err)
	}
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = dataServer.Shutdown(shutdownCtx)
	_ = httpsServer.Shutdown(shutdownCtx)
	if adminOnly {
		_ = adminServer.Shutdown(shutdownCtx)
	}
	if h3Server != nil {
		_ = h3Server.Close()
	}
	logger.Println("节点已退出")
}
