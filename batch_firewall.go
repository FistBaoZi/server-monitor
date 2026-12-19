package main

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

const maxFailedIPBatch = 200

type failedIPBlockRequest struct {
	IPs []string `json:"ips"`
}

type failedIPBlockFailure struct {
	IP    string `json:"ip"`
	Error string `json:"error"`
}

type failedIPBlockResult struct {
	State          FirewallState          `json:"state"`
	Blocked        []string               `json:"blocked"`
	AlreadyBlocked []string               `json:"alreadyBlocked"`
	Skipped        []string               `json:"skipped"`
	Failed         []failedIPBlockFailure `json:"failed"`
	Message        string                 `json:"message"`
}

func failedLoginIPs(attempts []LoginAttempt) []string {
	seen := make(map[string]struct{})
	for _, attempt := range attempts {
		if attempt.Result != "failed" && attempt.Result != "invalid" {
			continue
		}
		ip, err := validateBlockIP(attempt.Source)
		if err == nil {
			seen[ip] = struct{}{}
		}
	}
	ips := make([]string, 0, len(seen))
	for ip := range seen {
		ips = append(ips, ip)
	}
	slices.Sort(ips)
	return ips
}

func (a *app) blockFailedLoginIPs(w http.ResponseWriter, r *http.Request) {
	if !emptyAction(w, r) {
		return
	}
	history := collectLoginHistory(r.Context())
	result, err := a.blockIPBatch(r, failedLoginIPs(history.Attempts))
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *app) blockFailedIPsFromNode(w http.ResponseWriter, r *http.Request) {
	var request failedIPBlockRequest
	if err := decodeJSON(w, r, &request); err != nil || len(request.IPs) > maxFailedIPBatch {
		writeError(w, http.StatusBadRequest, "批量封禁请求无效。")
		return
	}
	result, err := a.blockIPBatch(r, request.IPs)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *app) blockIPBatch(r *http.Request, candidates []string) (failedIPBlockResult, error) {
	result := failedIPBlockResult{
		Blocked:        []string{},
		AlreadyBlocked: []string{},
		Skipped:        []string{},
		Failed:         []failedIPBlockFailure{},
	}
	if len(candidates) > maxFailedIPBatch {
		return result, errors.New("失败 IP 数量超过单次封禁上限，请先缩小 SSH 日志范围")
	}
	a.firewallMu.Lock()
	defer a.firewallMu.Unlock()
	initial := a.firewallStatus(r)
	if !initial.Active {
		if initial.Notice != "" {
			return result, errors.New(initial.Notice)
		}
		return result, errors.New("防火墙未启用，批量封禁已停止")
	}
	protected := make(map[string]struct{}, len(initial.ProtectedIPs)+2)
	for _, ip := range initial.ProtectedIPs {
		protected[ip] = struct{}{}
	}
	protected[initial.ClientIP] = struct{}{}
	protected[initial.ServerIP] = struct{}{}
	existing := make(map[string]struct{}, len(initial.Rules))
	for _, rule := range initial.Rules {
		existing[rule.Source] = struct{}{}
	}
	unique := make(map[string]struct{}, len(candidates))
	var pending []string
	for _, candidate := range candidates {
		ip, err := validateBlockIP(candidate)
		if err != nil {
			result.Failed = append(result.Failed, failedIPBlockFailure{IP: candidate, Error: err.Error()})
			continue
		}
		if _, ok := unique[ip]; ok {
			continue
		}
		unique[ip] = struct{}{}
		if _, ok := protected[ip]; ok {
			result.Skipped = append(result.Skipped, ip)
			continue
		}
		if _, ok := existing[ip]; ok {
			result.AlreadyBlocked = append(result.AlreadyBlocked, ip)
			continue
		}
		pending = append(pending, ip)
	}
	if len(pending) == 0 {
		result.State = initial
		result.Message = failedIPBlockSummary(result)
		return result, nil
	}
	commandFailures := make(map[string]string)
	for _, ip := range pending {
		if err := a.runUFW("block", ip); err != nil {
			commandFailures[ip] = err.Error()
		}
	}
	updated := a.firewallStatus(r)
	result.State = updated
	updatedRules := make(map[string]FirewallRule, len(updated.Rules))
	for _, rule := range updated.Rules {
		updatedRules[rule.Source] = rule
	}
	for _, ip := range pending {
		if err := commandFailures[ip]; err != "" {
			result.Failed = append(result.Failed, failedIPBlockFailure{IP: ip, Error: err})
			continue
		}
		if !updated.Active {
			detail := updated.Notice
			if detail == "" {
				detail = "无法复核封禁状态"
			}
			result.Failed = append(result.Failed, failedIPBlockFailure{IP: ip, Error: detail})
			continue
		}
		if rule, ok := updatedRules[ip]; ok {
			if rule.Managed && !rule.Shadowed {
				result.Blocked = append(result.Blocked, ip)
			} else {
				result.AlreadyBlocked = append(result.AlreadyBlocked, ip)
			}
			continue
		}
		result.Failed = append(result.Failed, failedIPBlockFailure{IP: ip, Error: "防火墙状态中未发现新增规则"})
	}
	result.Message = failedIPBlockSummary(result)
	return result, nil
}

func failedIPBlockSummary(result failedIPBlockResult) string {
	return strings.Join([]string{
		"批量封禁完成",
		"成功 " + formatCount(len(result.Blocked)),
		"已封禁 " + formatCount(len(result.AlreadyBlocked)),
		"受保护地址跳过 " + formatCount(len(result.Skipped)),
		"失败 " + formatCount(len(result.Failed)),
	}, "，")
}

func formatCount(count int) string {
	return strconv.Itoa(count)
}
