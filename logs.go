package main

import (
	"context"
	"strings"
	"time"
)

const serviceLogLineLimit = 200

type serviceLogs struct {
	Lines     []string `json:"lines"`
	Error     string   `json:"error,omitempty"`
	UpdatedAt string   `json:"updatedAt"`
}

// collectServiceLogs reads only this application's systemd unit. The command
// arguments and output limit are fixed so callers cannot use it to inspect
// other units or request an unbounded journal dump.
func collectServiceLogs(parent context.Context) serviceLogs {
	result := serviceLogs{
		Lines:     []string{},
		UpdatedAt: time.Now().In(time.FixedZone("UTC+8", 8*60*60)).Format("2006-01-02 15:04:05"),
	}
	output, err := runOutput(parent, 10*time.Second,
		"journalctl",
		"--unit=server-monitor.service",
		"--no-pager",
		"--output=short-iso-precise",
		"--lines=200",
	)
	if output != "" {
		result.Lines = tailLines(output, serviceLogLineLimit)
	}
	if err != nil {
		detail := strings.TrimSpace(output)
		result.Error = "无法读取 server-monitor.service 日志。请确认 journalctl 可用，并检查服务账号是否有 systemd journal 读取权限。"
		if detail != "" {
			diagnostic := []rune(detail)
			if len(diagnostic) > 1200 {
				diagnostic = diagnostic[len(diagnostic)-1200:]
			}
			result.Error += " journalctl 返回：" + string(diagnostic)
		}
	}
	return result
}
