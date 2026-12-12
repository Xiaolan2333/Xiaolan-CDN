// Command master 是 CDN 主控服务：管理域名/节点/缓存规则，并通过 MySQL 下发配置。
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/config"
	"github.com/Xiaolan2333/Xiaolan-CDN/internal/master"
)

func main() {
	configPath := flag.String("config", "configs/master.json", "主控配置文件路径")
	flag.Parse()

	logger := log.New(os.Stdout, "[master] ", log.LstdFlags|log.Lshortfile)
	cfg, err := config.LoadMaster(*configPath)
	if err != nil {
		logger.Fatalf("加载配置失败: %v", err)
	}
	if cfg.MySQLDSN == "" {
		logger.Fatal("mysql_dsn 不能为空")
	}

	store, err := master.OpenStore(cfg.MySQLDSN)
	if err != nil {
		logger.Fatalf("初始化数据库失败: %v", err)
	}
	defer store.Close()

	// 远端 MySQL 在启动阶段可能较慢（含首次迁移），给足 90 秒。
	initCtx, initCancel := context.WithTimeout(context.Background(), 90*time.Second)
	settings, created, err := store.EnsureMasterSettings(initCtx)
	if err != nil {
		initCancel()
		logger.Fatalf("初始化主控设置失败: %v", err)
	}
	if created {
		logger.Printf("已生成管理员令牌并写入数据库，请妥善保存: %s", settings.AdminToken)
	}
	if err := store.EnsureDefaultAdmin(initCtx); err != nil {
		initCancel()
		logger.Fatalf("初始化默认管理员失败: %v", err)
	}
	if err := store.EnsureDefaultPlan(initCtx); err != nil {
		initCancel()
		logger.Fatalf("初始化默认套餐失败: %v", err)
	}
	if cname, _ := store.GetMeta(initCtx, "default_cname"); cname == "" || cname == master.LegacyDefaultCNAME {
		if err := store.SetMeta(initCtx, "default_cname", master.DefaultCNAMEAccess); err != nil {
			logger.Printf("设置默认 CNAME 失败: %v", err)
		}
	}
	initCancel()

	server := master.NewServer(cfg, store, logger)
	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.RunBackgroundTasks(ctx)

	// 面板可独立监听端口（含 HTTPS）；未设置端口时与主控共用。
	panelServer, err := server.StartPanel()
	if err != nil {
		// 面板证书/监听配置错误不应拖垮主控数据面与后台任务。
		// 保留主控运行，管理员可通过日志定位并修复面板配置后重启。
		logger.Printf("启动 Web 控制台失败，主控继续运行但面板暂不可用: %v", err)
		panelServer = nil
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Printf("主控已启动，监听 %s", cfg.ListenAddr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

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
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		logger.Printf("关闭服务失败: %v", err)
	}
	if panelServer != nil {
		if err := panelServer.Shutdown(shutdownCtx); err != nil {
			logger.Printf("关闭 Web 控制台失败: %v", err)
		}
	}
	logger.Println("主控已退出")
}
