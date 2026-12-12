package master

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Xiaolan2333/Xiaolan-CDN/internal/model"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type dnsCheckResult struct {
	Loss      float64
	Failures  int
	Samples   int
	Detail    string
	LastError string
}

func clampInt(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func tcpPing(host string, port int, timeout time.Duration) error {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

func httpPing(ctx context.Context, target, path string, timeout time.Duration) error {
	rawURL := strings.TrimSpace(target)
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "http://" + rawURL
	}
	if path != "" && path != "/" {
		if u, err := url.Parse(rawURL); err == nil {
			u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(path, "/")
			rawURL = u.String()
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("HTTP 状态 %d", resp.StatusCode)
	}
	return nil
}

// icmpPing 发送 ICMP Echo 请求。该能力通常需要 root/CAP_NET_RAW；
// 普通用户部署请优先使用 TCP 或 HTTP 检测方式，详见 docs/dns-failover.md。
func icmpPing(host string, timeout time.Duration, seq int) error {
	ipAddr, err := net.ResolveIPAddr("ip4", host)
	if err != nil {
		return err
	}
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return fmt.Errorf("ICMP 检测不可用（通常需要 root 或 CAP_NET_RAW，建议改用 TCP/HTTP 检测）: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho, Code: 0,
		Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: seq, Data: []byte("xiaolan-cdn-dns")},
	}
	payload, err := msg.Marshal(nil)
	if err != nil {
		return err
	}
	if _, err := conn.WriteTo(payload, &net.UDPAddr{IP: ipAddr.IP}); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		return err
	}
	reply, err := icmp.ParseMessage(int(ipv4.ICMPTypeEchoReply.Protocol()), buf[:n])
	if err != nil {
		return err
	}
	if reply.Type != ipv4.ICMPTypeEchoReply {
		return fmt.Errorf("收到非 EchoReply 响应: %s", reply.Type)
	}
	return nil
}

// checkDNSTarget 按配置采样并计算丢包率。
func checkDNSTarget(ctx context.Context, c *model.DNSFailoverConfig) dnsCheckResult {
	samples := clampInt(c.SampleCount, 1, 20)
	timeout := time.Duration(clampInt(c.TimeoutMS, 100, 60000)) * time.Millisecond
	res := dnsCheckResult{Samples: samples}
	var lastErr error
	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			return res
		}
		var err error
		switch c.CheckMethod {
		case model.DNSCheckTCPing:
			err = tcpPing(c.CheckTarget, clampInt(c.CheckPort, 1, 65535), timeout)
		case model.DNSCheckHTTP:
			err = httpPing(ctx, c.CheckTarget, c.CheckPath, timeout)
		case model.DNSCheckICMP:
			err = icmpPing(c.CheckTarget, timeout, i+1)
		default:
			err = fmt.Errorf("未知检测方式 %s", c.CheckMethod)
		}
		if err != nil {
			res.Failures++
			lastErr = err
		}
	}
	res.Loss = float64(res.Failures) * 100 / float64(samples)
	if lastErr != nil {
		res.LastError = lastErr.Error()
	}
	res.Detail = fmt.Sprintf("%s %s 采样 %d/%d 失败，丢包率 %.2f%%",
		c.CheckMethod, c.CheckTarget, res.Failures, samples, res.Loss)
	return res
}
