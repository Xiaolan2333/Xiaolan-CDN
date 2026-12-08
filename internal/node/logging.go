package node

import "github.com/Xiaolan2333/Xiaolan-CDN/internal/model"

// LogCollector 缓冲访问日志，由心跳循环批量上报主控。
type LogCollector struct {
	ch chan model.AccessLogEntry
}

// NewLogCollector 创建日志收集器。
func NewLogCollector(size int) *LogCollector {
	if size <= 0 {
		size = 1024
	}
	return &LogCollector{ch: make(chan model.AccessLogEntry, size)}
}

// Push 非阻塞写入一条日志。
func (l *LogCollector) Push(entry model.AccessLogEntry) {
	select {
	case l.ch <- entry:
	default:
	}
}

// Drain 取出最多 max 条日志。
func (l *LogCollector) Drain(max int) []model.AccessLogEntry {
	out := make([]model.AccessLogEntry, 0, max)
	for len(out) < max {
		select {
		case e := <-l.ch:
			out = append(out, e)
		default:
			return out
		}
	}
	return out
}
