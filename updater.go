package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	githubReleaseAPI = "https://api.github.com/repos/FistBaoZi/server-monitor/releases/tags/latest"
	githubRepo       = "FistBaoZi/server-monitor"
	githubUserAgent  = "server-monitor-updater"
	maxReleaseJSON   = 1 << 20
	maxUpdateAsset   = 48 << 20
	serviceBinary    = "/usr/local/bin/server-monitor"
	updateHelperPath = "/usr/local/sbin/server-monitor-update"
)

var appBuild = "0"

type updateState struct {
	Configured bool   `json:"configured"`
	Current    string `json:"currentBuild"`
	Latest     string `json:"latestBuild,omitempty"`
	Available  bool   `json:"available"`
	Notes      string `json:"notes,omitempty"`
}

type githubRelease struct {
	TagName    string               `json:"tag_name"`
	Body       string               `json:"body"`
	Draft      bool                 `json:"draft"`
	Prerelease bool                 `json:"prerelease"`
	Assets     []githubReleaseAsset `json:"assets"`
}

type githubReleaseAsset struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	URL      string `json:"url"`
	Digest   string `json:"digest"`
	Download string `json:"browser_download_url"`
}

func updateTokenPath(directory string) string {
	return filepath.Join(directory, "github-token")
}

func validGitHubToken(value string) bool {
	if len(value) < 30 || len(value) > 256 || strings.TrimSpace(value) != value {
		return false
	}
	if !(strings.HasPrefix(value, "github_pat_") || strings.HasPrefix(value, "ghp_") ||
		strings.HasPrefix(value, "gho_") || strings.HasPrefix(value, "ghu_") ||
		strings.HasPrefix(value, "ghs_") || strings.HasPrefix(value, "ghr_") ||
		len(value) == 40) {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '_') {
			return false
		}
	}
	return true
}

func saveGitHubToken(directory, token string) error {
	token = strings.TrimSpace(token)
	if !validGitHubToken(token) {
		return errors.New("GitHub 访问令牌格式无效")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	path := updateTokenPath(directory)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readGitHubToken(directory string) (string, error) {
	path := updateTokenPath(directory)
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || runtime.GOOS == "linux" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("GitHub 访问令牌文件权限不安全")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if !validGitHubToken(token) {
		return "", errors.New("GitHub 访问令牌无效")
	}
	return token, nil
}

func (a *app) getUpdateState() updateState {
	state := updateState{Current: appBuild}
	if _, err := readGitHubToken(a.cfg.dataDirectory); err == nil {
		state.Configured = true
	}
	return state
}

func (a *app) checkForUpdate(ctx context.Context) (updateState, error) {
	token, err := readGitHubToken(a.cfg.dataDirectory)
	if err != nil {
		return updateState{}, errors.New("请先保存具有私有仓库只读权限的 GitHub 访问令牌")
	}
	state, _, err := latestPrivateRelease(ctx, token, appBuild)
	if err != nil {
		return updateState{}, err
	}
	state.Configured = true
	return state, nil
}

func (a *app) saveUpdateToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "GitHub 访问令牌格式无效")
		return
	}
	if err := saveGitHubToken(a.cfg.dataDirectory, body.Token); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": true, "currentBuild": appBuild})
}

func (a *app) deleteUpdateToken(w http.ResponseWriter, r *http.Request) {
	err := os.Remove(updateTokenPath(a.cfg.dataDirectory))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, "无法删除服务器上的 GitHub 访问令牌")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"configured": false})
}

func (a *app) checkUpdateHandler(w http.ResponseWriter, r *http.Request) {
	state, err := a.checkForUpdate(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, state)
}

func (a *app) startUpdateHandler(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Build string `json:"build"`
	}
	if err := decodeJSON(w, r, &body); err != nil || body.Build == "" {
		writeError(w, http.StatusBadRequest, "请先检查最新更新")
		return
	}
	state, err := a.checkForUpdate(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if !state.Available || state.Latest != body.Build {
		writeError(w, http.StatusConflict, "最新发布内容已变化，请重新检查更新")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	_, err = runOutput(ctx, 10*time.Second, "sudo", "-n", updateHelperPath, "--update-helper", "start")
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "无法启动系统更新任务，请检查安装时配置的 sudoers 权限")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "message": "更新任务已交给 systemd 执行，服务稍后会重启。"})
}

func latestPrivateRelease(parent context.Context, token, currentBuild string) (updateState, githubReleaseAsset, error) {
	state := updateState{Current: currentBuild}
	current, err := strconv.ParseUint(currentBuild, 10, 64)
	if err != nil {
		return state, githubReleaseAsset{}, errors.New("本机构建信息无效")
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, githubReleaseAPI, nil)
	if err != nil {
		return state, githubReleaseAsset{}, errors.New("无法创建 GitHub 请求")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", githubUserAgent)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return state, githubReleaseAsset{}, errors.New("无法连接 GitHub，请检查服务器网络")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return state, githubReleaseAsset{}, errors.New("GitHub 访问令牌无效或缺少该私有仓库的 Contents 读取权限")
	case http.StatusNotFound:
		return state, githubReleaseAsset{}, errors.New("私有仓库尚未发布可用更新")
	case http.StatusTooManyRequests:
		return state, githubReleaseAsset{}, errors.New("GitHub 暂时限制了请求，请稍后重试")
	case http.StatusOK:
	default:
		return state, githubReleaseAsset{}, fmt.Errorf("检查更新失败，GitHub 返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseJSON+1))
	if err != nil || len(body) > maxReleaseJSON {
		return state, githubReleaseAsset{}, errors.New("GitHub 发布信息过大或无法读取")
	}
	var release githubRelease
	if err := json.Unmarshal(body, &release); err != nil {
		return state, githubReleaseAsset{}, errors.New("GitHub 发布信息格式无效")
	}
	if release.TagName != "latest" || release.Draft || release.Prerelease {
		return state, githubReleaseAsset{}, errors.New("GitHub latest 发布状态无效")
	}
	_, metadata, found := strings.Cut(strings.ReplaceAll(release.Body, "\r\n", "\n"), "<!-- server-monitor updater\n")
	if !found {
		return state, githubReleaseAsset{}, errors.New("GitHub 发布信息缺少构建编号")
	}
	lines := strings.SplitN(strings.TrimSpace(metadata), "\n", 2)
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "build=") || lines[1] != "-->" {
		return state, githubReleaseAsset{}, errors.New("GitHub 发布信息格式无效")
	}
	build := strings.TrimPrefix(lines[0], "build=")
	latest, err := strconv.ParseUint(build, 10, 64)
	if err != nil || latest == 0 || strings.HasPrefix(build, "0") {
		return state, githubReleaseAsset{}, errors.New("GitHub 构建编号无效")
	}
	state.Latest = build
	if latest <= current {
		return state, githubReleaseAsset{}, nil
	}
	name, err := updateAssetName(runtime.GOARCH)
	if err != nil {
		return state, githubReleaseAsset{}, err
	}
	var selected githubReleaseAsset
	for _, asset := range release.Assets {
		if asset.Name != name {
			continue
		}
		if selected.ID != 0 || asset.ID <= 0 || asset.Size <= 0 || asset.Size > maxUpdateAsset ||
			!validGitHubAssetURL(asset.URL, asset.ID) || !validGitHubDigest(asset.Digest) {
			return state, githubReleaseAsset{}, errors.New("更新附件信息无效")
		}
		selected = asset
	}
	if selected.ID == 0 {
		return state, githubReleaseAsset{}, fmt.Errorf("本次发布缺少当前服务器架构的更新文件（%s）", name)
	}
	state.Available = true
	state.Notes = strings.TrimSpace(strings.SplitN(release.Body, "<!-- server-monitor updater", 2)[0])
	return state, selected, nil
}

func updateAssetName(arch string) (string, error) {
	switch arch {
	case "amd64", "arm64":
		return "server-monitor-linux-" + arch + ".tar.gz", nil
	default:
		return "", errors.New("此服务器架构暂不支持在线更新")
	}
}

func validGitHubAssetURL(value string, id int64) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Host == "api.github.com" &&
		u.Path == fmt.Sprintf("/repos/%s/releases/assets/%d", githubRepo, id) && u.RawQuery == ""
}

func validGitHubDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256:") {
		return false
	}
	decoded, err := hex.DecodeString(strings.TrimPrefix(value, "sha256:"))
	return err == nil && len(decoded) == sha256.Size
}

func downloadPrivateReleaseAsset(parent context.Context, token string, asset githubReleaseAsset) ([]byte, error) {
	if !validGitHubAssetURL(asset.URL, asset.ID) || asset.Size <= 0 || asset.Size > maxUpdateAsset || !validGitHubDigest(asset.Digest) {
		return nil, errors.New("更新附件校验信息无效")
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, asset.URL, nil)
	if err != nil {
		return nil, errors.New("无法创建更新下载请求")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", githubUserAgent)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("无法从 GitHub 下载更新")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location, parseErr := url.Parse(resp.Header.Get("Location"))
		_ = resp.Body.Close()
		if parseErr != nil || !validAssetRedirect(location) {
			return nil, errors.New("GitHub 更新下载地址无效")
		}
		second, requestErr := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
		if requestErr != nil {
			return nil, errors.New("无法创建更新下载请求")
		}
		second.Header.Set("User-Agent", githubUserAgent)
		resp, err = (&http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 || !validAssetRedirect(req.URL) {
				return errors.New("GitHub 更新重定向地址无效")
			}
			return nil
		}}).Do(second)
		if err != nil {
			return nil, errors.New("无法下载 GitHub 更新文件")
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub 更新下载失败，HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != asset.Size {
		return nil, errors.New("更新文件大小与 GitHub 附件信息不一致")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, asset.Size+1))
	if err != nil || int64(len(data)) != asset.Size {
		return nil, errors.New("更新文件下载不完整")
	}
	hash := sha256.Sum256(data)
	if !strings.EqualFold(asset.Digest, "sha256:"+hex.EncodeToString(hash[:])) {
		return nil, errors.New("更新文件 SHA-256 校验失败")
	}
	return data, nil
}

func validAssetRedirect(u *url.URL) bool {
	if u == nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	return u.Host == "release-assets.githubusercontent.com" || u.Host == "objects.githubusercontent.com" ||
		u.Host == "github.com" || u.Host == "api.github.com"
}

func extractLinuxBinary(archive []byte, arch string) ([]byte, error) {
	name, err := updateAssetName(arch)
	if err != nil {
		return nil, err
	}
	target := filepath.ToSlash(filepath.Join("server-monitor", "dist", strings.TrimSuffix(name, ".tar.gz")))
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, errors.New("更新压缩包格式无效")
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	var total int64
	entries := 0
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("无法读取更新压缩包")
		}
		entries++
		if entries > 256 || header.Size < 0 || total+header.Size > 128<<20 {
			return nil, errors.New("更新压缩包内容超过安全限制")
		}
		total += header.Size
		path := filepath.ToSlash(filepath.Clean(filepath.FromSlash(header.Name)))
		if filepath.IsAbs(header.Name) || strings.HasPrefix(path, "../") || path == ".." {
			return nil, errors.New("更新压缩包包含无效路径")
		}
		if header.Typeflag != tar.TypeDir && header.Typeflag != tar.TypeReg {
			return nil, errors.New("更新压缩包包含不支持的文件类型")
		}
		if path != target {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > 32<<20 {
			return nil, errors.New("更新程序文件无效")
		}
		data, err := io.ReadAll(io.LimitReader(reader, header.Size+1))
		if err != nil || int64(len(data)) != header.Size {
			return nil, errors.New("更新程序解压失败")
		}
		if err := verifyELFArchitecture(data, arch); err != nil {
			return nil, err
		}
		return data, nil
	}
	return nil, fmt.Errorf("更新包中未找到 %s", filepath.Base(target))
}

func verifyELFArchitecture(data []byte, arch string) error {
	file, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return errors.New("更新程序不是有效的 Linux ELF 文件")
	}
	defer file.Close()
	want := elf.EM_X86_64
	if arch == "arm64" {
		want = elf.EM_AARCH64
	}
	if arch != "amd64" && arch != "arm64" || file.Class != elf.ELFCLASS64 || file.Machine != want {
		return errors.New("更新程序与服务器 CPU 架构不匹配")
	}
	return nil
}

func runUpdateHelper(args []string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("系统更新辅助程序必须在 Linux root 权限下运行")
	}
	if len(args) != 1 {
		return errors.New("更新辅助程序参数无效")
	}
	switch args[0] {
	case "start":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--unit=server-monitor-updater", "--collect", "--no-block", updateHelperPath, "--update-helper", "install")
		output, err := command.CombinedOutput()
		if err != nil {
			return fmt.Errorf("无法启动独立更新任务：%s", strings.TrimSpace(string(output)))
		}
		return nil
	case "install":
		return installLatestUpdate()
	default:
		return errors.New("更新辅助程序动作无效")
	}
}

func installLatestUpdate() error {
	directory := configuredDataDirectory()
	token, err := readGitHubToken(directory)
	if err != nil {
		return errors.New("服务器端未配置有效的 GitHub 访问令牌")
	}
	state, asset, err := latestPrivateRelease(context.Background(), token, appBuild)
	if err != nil {
		return err
	}
	if !state.Available {
		return errors.New("没有可安装的新版本")
	}
	archive, err := downloadPrivateReleaseAsset(context.Background(), token, asset)
	if err != nil {
		return err
	}
	binary, err := extractLinuxBinary(archive, runtime.GOARCH)
	if err != nil {
		return err
	}
	return replaceBinariesAndRestart(binary)
}

func configuredDataDirectory() string {
	data, err := os.ReadFile("/etc/server-monitor.env")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			value, ok := strings.CutPrefix(strings.TrimSpace(line), "MONITOR_DATA_DIR=")
			if !ok {
				continue
			}
			value = strings.TrimSpace(value)
			if filepath.IsAbs(value) && filepath.Clean(value) == value {
				return value
			}
		}
	}
	return "/var/lib/server-monitor"
}

func replaceBinariesAndRestart(binary []byte) error {
	if err := verifyELFArchitecture(binary, runtime.GOARCH); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(serviceBinary), 0755); err != nil {
		return errors.New("无法访问服务器程序目录")
	}
	if err := os.MkdirAll(filepath.Dir(updateHelperPath), 0755); err != nil {
		return errors.New("无法访问更新辅助程序目录")
	}
	serviceTemp := serviceBinary + ".new"
	helperTemp := updateHelperPath + ".new"
	defer os.Remove(serviceTemp)
	defer os.Remove(helperTemp)
	if err := writeRootBinary(serviceTemp, binary); err != nil {
		return err
	}
	if err := writeRootBinary(helperTemp, binary); err != nil {
		_ = os.Remove(serviceTemp)
		return err
	}
	serviceBackup := serviceBinary + ".previous"
	helperBackup := updateHelperPath + ".previous"
	if err := removePrevious(serviceBackup); err != nil {
		return errors.New("无法清理服务器程序备份")
	}
	if err := removePrevious(helperBackup); err != nil {
		return errors.New("无法清理更新辅助程序备份")
	}
	serviceHadOld, err := backupExistingBinary(serviceBinary, serviceBackup)
	if err != nil || !serviceHadOld {
		return errors.New("无法备份当前服务器程序")
	}
	helperHadOld, err := backupExistingBinary(updateHelperPath, helperBackup)
	if err != nil || !helperHadOld {
		_ = os.Rename(serviceBackup, serviceBinary)
		return errors.New("无法备份当前更新辅助程序")
	}
	serviceInstalled, helperInstalled := false, false
	rollback := func() {
		if serviceInstalled {
			_ = os.Remove(serviceBinary)
		}
		if helperInstalled {
			_ = os.Remove(updateHelperPath)
		}
		if serviceHadOld {
			_ = os.Rename(serviceBackup, serviceBinary)
		}
		if helperHadOld {
			_ = os.Rename(helperBackup, updateHelperPath)
		}
		_, _ = runOutput(context.Background(), 30*time.Second, "/usr/bin/systemctl", "restart", "server-monitor.service")
	}
	if err := os.Rename(serviceTemp, serviceBinary); err != nil {
		rollback()
		return errors.New("替换服务器程序失败，已尝试恢复旧版本")
	}
	serviceInstalled = true
	if err := os.Rename(helperTemp, updateHelperPath); err != nil {
		rollback()
		return errors.New("替换更新辅助程序失败，已尝试恢复旧版本")
	}
	helperInstalled = true
	if _, err := runOutput(context.Background(), 30*time.Second, "/usr/bin/systemctl", "restart", "server-monitor.service"); err != nil {
		rollback()
		return errors.New("新版本启动失败，已回滚到旧版本")
	}
	if !waitForUpdatedService(30 * time.Second) {
		rollback()
		return errors.New("更新后健康检查失败，已回滚到旧版本")
	}
	return nil
}

func writeRootBinary(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0755)
	if err != nil {
		return errors.New("无法写入更新程序")
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return errors.New("保存更新程序失败")
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return errors.New("同步更新程序失败")
	}
	if err := file.Close(); err != nil {
		return errors.New("关闭更新程序文件失败")
	}
	return os.Chmod(path, 0755)
}

func removePrevious(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func backupExistingBinary(from, to string) (bool, error) {
	info, err := os.Lstat(from)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("target is not a regular file")
	}
	if err := os.Rename(from, to); err != nil {
		return false, err
	}
	return true, nil
}

func waitForUpdatedService(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://127.0.0.1:28081/api/session")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}
