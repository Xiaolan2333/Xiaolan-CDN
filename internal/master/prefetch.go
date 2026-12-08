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

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
)

func (s *Server) runPrefetchOnce(ctx context.Context) {
	tasks, err := s.store.PendingPrefetch(ctx, 3)
	if err != nil {
		s.log.Printf("查询预热任务失败: %v", err)
		return
	}
	if len(tasks) == 0 {
		return
	}
	// 与刷新任务同理：取全部节点，由推送结果判断可达性，
	// 避免节点被短暂标记离线时预热任务静默挂起。
	nodes, err := s.store.ListNodes(ctx, false)
	if err != nil {
		return
	}
	for _, task := range tasks {
		if ctx.Err() != nil {
			return
		}
		var paths []string
		if err := json.Unmarshal([]byte(task.Path), &paths); err != nil {
			_ = s.store.FinishPrefetch(ctx, task.ID, false, err.Error())
			continue
		}
		var errs []string
		var mu sync.Mutex
		sent := 0
		// 节点之间并发推送，避免单节点慢响应拖住整批任务。
		var wg sync.WaitGroup
		for _, node := range nodes {
			target := pushAddr(node)
			if target == "" || node.Token == "" {
				continue
			}
			wg.Add(1)
			go func(node model.Node, target string) {
				defer wg.Done()
				if err := s.pushPrefetch(ctx, target, node.Token, task.Domain, paths); err != nil {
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
		if sent > 0 && len(errs) == 0 {
			_ = s.store.FinishPrefetch(ctx, task.ID, true, "")
			s.log.Printf("预热任务 %d 已完成: %s", task.ID, task.Domain)
			continue
		}
		// 部分节点成功也视为完成：避免单个离线节点导致任务反复失败。
		if sent > 0 {
			sort.Strings(errs)
			msg := strings.Join(errs, "; ")
			_ = s.store.FinishPrefetch(ctx, task.ID, true, msg)
			s.log.Printf("预热任务 %d 部分完成（%d 个节点成功，失败: %s）: %s",
				task.ID, sent, msg, task.Domain)
			continue
		}
		sort.Strings(errs)
		msg := strings.Join(errs, "; ")
		_ = s.store.AttemptPrefetch(ctx, task.ID, msg)
		if task.Attempts+1 >= 3 {
			_ = s.store.FinishPrefetch(ctx, task.ID, false, msg)
		}
	}
}

func (s *Server) pushPrefetch(ctx context.Context, adminAddr, token, domain string, paths []string) error {
	body, err := json.Marshal(map[string]any{"domain": domain, "paths": paths})
	if err != nil {
		return err
	}
	url := "http://" + strings.TrimPrefix(adminAddr, "http://") + "/_admin/prefetch"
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
	if resp.StatusCode >= 300 {
		return fmt.Errorf("节点返回 %s", resp.Status)
	}
	return nil
}
