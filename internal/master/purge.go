package master

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

const maxPurgeAttempts = 3

// pushBatchComplete 只有全部目标节点都推送成功时才认为批量任务完成。
// 部分成功必须继续重试，不能把仍有旧缓存的节点静默留在后面。
func pushBatchComplete(attempted, sent int, errs []string) bool {
	return attempted > 0 && sent == attempted && len(errs) == 0
}

// pushAddr 返回向节点推送管理命令应使用的地址。
// 管理面拆到独立端口时用 AdminAddress，否则回退到数据面地址。
func pushAddr(node model.Node) string {
	if strings.TrimSpace(node.AdminAddress) != "" {
		return node.AdminAddress
	}
	return node.Address
}

// RunBackgroundTasks 定期标记离线节点并下发刷新任务。
func (s *Server) RunBackgroundTasks(ctx context.Context) {
	// 节点控制面：主控每 5 秒轮询全部节点（采集状态 + 推送配置）。
	// 节点不主动连接主控，在线判定完全基于轮询结果。
	pollTicker := time.NewTicker(pollInterval)
	purgeTicker := time.NewTicker(time.Duration(s.setting().PurgeIntervalSec) * time.Second)
	settingsTicker := time.NewTicker(time.Minute)
	logTicker := time.NewTicker(time.Hour)
	certTicker := time.NewTicker(6 * time.Hour)
	dnsTicker := time.NewTicker(5 * time.Second)
	defer pollTicker.Stop()
	defer purgeTicker.Stop()
	defer settingsTicker.Stop()
	defer logTicker.Stop()
	defer certTicker.Stop()
	defer dnsTicker.Stop()
	// 启动后立即轮询一次，避免面板显示离线直到第一个 tick。
	go s.pollNodesOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-settingsTicker.C:
			s.refreshSettings()
		case <-logTicker.C:
			if err := s.store.CleanupLogs(ctx); err != nil {
				s.log.Printf("清理过期日志失败: %v", err)
			}
			if err := s.store.CleanupSessions(ctx); err != nil {
				s.log.Printf("清理过期会话失败: %v", err)
			}
			if err := s.store.CleanupStats(ctx); err != nil {
				s.log.Printf("清理过期指标失败: %v", err)
			}
			if err := s.store.CleanupExpiredChallenges(ctx); err != nil {
				s.log.Printf("清理过期 ACME 挑战失败: %v", err)
			}
		case <-certTicker.C:
			s.renewCertificates(ctx)
		case <-dnsTicker.C:
			s.runDNSFailoverOnce(ctx)
		case <-pollTicker.C:
			s.pollNodesOnce(ctx)
		case <-purgeTicker.C:
			s.runPurgeOnce(ctx)
			s.runPrefetchOnce(ctx)
		}
	}
}

func (s *Server) runPurgeOnce(ctx context.Context) {
	tasks, err := s.store.PendingPurge(ctx, maxPurgeAttempts)
	if err != nil {
		s.log.Printf("查询刷新任务失败: %v", err)
		return
	}
	if len(tasks) == 0 {
		return
	}
	// 注意：这里取全部节点而不是仅在线节点。
	// 在线状态由轮询维护，远端 MySQL 抖动时节点可能被短暂标记离线，
	// 若只挑"在线"节点，刷新任务会静默挂起（永远 pending）。
	// 真正的可达性由下面的推送结果决定。
	nodes, err := s.store.ListNodes(ctx, false)
	if err != nil {
		s.log.Printf("查询节点失败: %v", err)
		return
	}
	for _, task := range tasks {
		if ctx.Err() != nil {
			return
		}
		var errs []string
		var mu sync.Mutex
		sent := 0
		attempted := 0
		// 节点之间并发推送：单节点超时不再拖慢其余节点与后续任务。
		var wg sync.WaitGroup
		for _, node := range nodes {
			target := pushAddr(node)
			attempted++
			if target == "" || node.Token == "" {
				mu.Lock()
				errs = append(errs, fmt.Sprintf("%s: 缺少管理面地址或令牌", node.Name))
				mu.Unlock()
				continue
			}
			wg.Add(1)
			go func(node model.Node, target string) {
				defer wg.Done()
				if err := s.pushPurge(ctx, target, node.Token, task.Domain, task.Path); err != nil {
					mu.Lock()
					errs = append(errs, fmt.Sprintf("%s: %v", node.Name, err))
					mu.Unlock()
				} else {
					mu.Lock()
					sent++
					mu.Unlock()
				}
			}(node, target)
		}
		wg.Wait()
		// 没有任何节点可推送：保留 pending 等待下一轮，不消耗重试次数。
		if attempted == 0 {
			continue
		}
		if pushBatchComplete(attempted, sent, errs) {
			if err := s.store.FinishPurge(ctx, task.ID, true, ""); err != nil {
				s.log.Printf("完成刷新任务失败: %v", err)
			}
			s.log.Printf("刷新任务 %d 已完成: %s%s", task.ID, task.Domain, task.Path)
			continue
		}
		// 只有全部目标节点成功才算完成；部分成功必须继续重试，
		// 否则未刷新成功的节点会长期保留旧缓存，而面板却显示任务已完成。
		sort.Strings(errs)
		msg := fmt.Sprintf("成功 %d/%d 个节点: %s", sent, attempted, strings.Join(errs, "; "))
		s.log.Printf("刷新任务 %d 未完全成功（%d/%d 个节点）: %s%s；%s",
			task.ID, sent, attempted, task.Domain, task.Path, msg)
		if err := s.store.AttemptPurge(ctx, task.ID, msg); err != nil {
			s.log.Printf("更新刷新任务失败: %v", err)
		}
		if task.Attempts+1 >= maxPurgeAttempts {
			if err := s.store.FinishPurge(ctx, task.ID, false, msg); err != nil {
				s.log.Printf("标记刷新任务失败: %v", err)
			}
		}
	}
}

func (s *Server) pushPurge(ctx context.Context, adminAddr, token, domain, path string) error {
	body, err := json.Marshal(model.PurgeRequest{Domain: domain, Path: path})
	if err != nil {
		return err
	}
	url := normalizeNodeAddr(adminAddr) + "/_admin/purge"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Node-Token", token)
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("节点返回 %s", resp.Status)
	}
	return nil
}
