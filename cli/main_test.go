package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAPIKey = "rsi_test_cli_unit_0123456789abcdef"

type mockGateway struct {
	mu              sync.Mutex
	server          *httptest.Server
	devicePolls     int
	signedOut       bool
	lastProjectHdr  string
	lastIdempKey    string
	sandboxNetwork  string
	allowedHosts    []string
	uploadedFiles   map[string][]byte
	execCalls       int
	jupyterToken    string
	sandboxWaitDone bool
}

func newMockGateway(t *testing.T) *mockGateway {
	t.Helper()
	mg := &mockGateway{
		sandboxNetwork: "gateway",
		uploadedFiles:  make(map[string][]byte),
		jupyterToken:   strings.Repeat("ab", 32), // 64 hex chars
	}
	mg.server = httptest.NewServer(http.HandlerFunc(mg.handle))
	t.Cleanup(mg.server.Close)
	return mg
}

func (mg *mockGateway) handle(w http.ResponseWriter, r *http.Request) {
	mg.mu.Lock()
	if p := r.Header.Get("X-Breadboard-Project"); p != "" {
		mg.lastProjectHdr = p
	}
	if k := r.Header.Get("Idempotency-Key"); k != "" {
		mg.lastIdempKey = k
	}
	mg.mu.Unlock()

	writeResp := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}

	sampleBox := func(id, state, network string) map[string]any {
		return map[string]any{
			"id":               id,
			"name":             "demo-box",
			"project_id":       "default",
			"state":            state,
			"lifecycle_seq":    2,
			"state_changed_ms": 1700000001000,
			"created_ms":       1700000000000,
			"retry_count":      0,
			"network":          network,
			"allowed_hosts":    mg.allowedHosts,
			"region":           "sg",
			"hardware": map[string]any{
				"cpu": map[string]any{"arch": "x86_64"},
			},
			"tunnels": []map[string]any{
				{"port": 8888, "host": "demo0123456789abcdefghijkl.tunnel.example.net", "tls_port": 443},
			},
			"spec": map[string]any{
				"runtime": "sandbox-vm",
				"cpu":     map[string]any{"vcpus": 2, "memory_mb": 4096},
				"disk_mb": 51200,
				"network": network,
				"ingress": map[string]any{"ports": []int{8888}, "allow_cidrs": []string{"0.0.0.0/0"}},
			},
		}
	}

	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/device/code":
		writeResp(http.StatusOK, map[string]any{
			"device_code":      "dev-code-123",
			"user_code":        "ABCD-1234",
			"verification_uri": mg.server.URL + "/device",
			"expires_in":       300,
			"interval":         0,
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/device/token":
		mg.mu.Lock()
		mg.devicePolls++
		poll := mg.devicePolls
		mg.mu.Unlock()
		if poll == 1 {
			writeResp(http.StatusBadRequest, map[string]any{"error": "authorization_pending"})
			return
		}
		writeResp(http.StatusOK, map[string]any{
			"access_token": "sess_browser_token_abcdef",
			"token_type":   "Bearer",
			"expires_in":   3600,
		})

	case r.Method == http.MethodPost && r.URL.Path == "/api/auth/sign-out":
		mg.mu.Lock()
		mg.signedOut = true
		mg.mu.Unlock()
		writeResp(http.StatusOK, map[string]any{"ok": true})

	case r.Method == http.MethodGet && r.URL.Path == "/v1/me":
		if r.Header.Get("Authorization") == "" {
			writeResp(http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "missing token"})
			return
		}
		writeResp(http.StatusOK, map[string]any{
			"via": "api_key",
			"user": map[string]any{
				"id":    "usr_01",
				"email": "dev@example.com",
				"name":  "Dev User",
			},
			"organization": map[string]any{
				"id":   "org_01",
				"slug": "bakelab",
				"name": "BakeLab",
			},
		})

	case r.Method == http.MethodGet && r.URL.Path == "/compute/healthz":
		writeResp(http.StatusOK, map[string]any{"ok": true, "sandbox_features": []string{"ingress"}})

	case r.Method == http.MethodGet && r.URL.Path == "/v1/projects":
		writeResp(http.StatusOK, map[string]any{
			"items": []map[string]any{
				{"id": "proj_1", "slug": "default", "name": "Default Project"},
				{"id": "proj_2", "slug": "ml-lab", "name": "ML Lab"},
			},
		})

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/projects/") && strings.HasSuffix(r.URL.Path, "/offers"):
		slug := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/projects/"), "/offers")
		writeResp(http.StatusOK, map[string]any{
			"project": slug,
			"gpus": map[string]any{
				"classes": []string{"cuda"},
				"models":  []string{"rtx5080"},
				"offered": []string{"rtx5080"},
				"per_gpu_limits": []map[string]any{
					{"vcpus": 16, "memory_mb": 65536, "disk_mb": 204800},
				},
			},
			"limits": map[string]any{
				"max_sandboxes":    10,
				"max_accelerators": 4,
				"max_vcpus":        64,
				"max_memory_mb":    262144,
				"max_life_seconds": 86400,
			},
		})

	case r.Method == http.MethodPost && r.URL.Path == "/compute/v1/sandboxes":
		writeResp(http.StatusCreated, sampleBox("sb_new_1", "creating", "gateway"))

	case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/sandboxes":
		writeResp(http.StatusOK, map[string]any{
			"items": []map[string]any{sampleBox("sb_123", "running", "gateway")},
		})

	case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/sandboxes/sb_new_1/wait":
		mg.mu.Lock()
		mg.sandboxWaitDone = true
		mg.mu.Unlock()
		writeResp(http.StatusOK, sampleBox("sb_new_1", "running", "gateway"))

	case r.Method == http.MethodGet && (r.URL.Path == "/compute/v1/sandboxes/sb_123" || r.URL.Path == "/compute/v1/sandboxes/sb_new_1"):
		id := filepath.Base(r.URL.Path)
		state := "running"
		if id == "sb_new_1" {
			mg.mu.Lock()
			if !mg.sandboxWaitDone {
				state = "creating"
			}
			mg.mu.Unlock()
		}
		writeResp(http.StatusOK, sampleBox(id, state, mg.sandboxNetwork))

	case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/sandboxes/sb_123/gpu":
		util := 0.75
		used := int64(8 * 1024 * 1024 * 1024)
		total := int64(16 * 1024 * 1024 * 1024)
		writeResp(http.StatusOK, map[string]any{
			"observed_ms": 1700000002000,
			"devices": []map[string]any{
				{"model": "rtx5080", "utilization_ratio": util, "memory_used_bytes": used, "memory_total_bytes": total},
			},
		})

	case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/sandboxes/sb_123/events":
		writeResp(http.StatusOK, map[string]any{
			"truncated": false,
			"items": []map[string]any{
				{"seq": 1, "state": "creating", "ts_ms": 1700000000000},
				{"seq": 2, "state": "running", "ts_ms": 1700000001000},
			},
		})

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec"):
		var body struct {
			Cmd []string `json:"cmd"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mg.mu.Lock()
		mg.execCalls++
		mg.mu.Unlock()
		execID := "exec_1"
		if len(body.Cmd) >= 4 && body.Cmd[3] == "rsibox-jupyter" {
			execID = "exec_jupyter"
		}
		writeResp(http.StatusAccepted, map[string]any{"exec_id": execID, "run_id": "run_1"})

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/compute/v1/execs/") && strings.HasSuffix(r.URL.Path, "/output"):
		execID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/compute/v1/execs/"), "/output")
		stdoutData := "hello from sandbox\n"
		if execID == "exec_jupyter" {
			stdoutData = fmt.Sprintf("RSIBOX_JUPYTER_READY {\"token\":\"%s\",\"reused\":false}\n", mg.jupyterToken)
		}
		writeResp(http.StatusOK, map[string]any{
			"exec": map[string]any{
				"exec_id":    execID,
				"run_id":     "run_1",
				"sandbox_id": "sb_123",
				"state":      "succeeded",
				"exit_code":  0,
				"oom_killed": false,
			},
			"output_complete": true,
			"stdout": map[string]any{
				"next_since": 1,
				"segments": []map[string]any{
					{"id": 1, "data": stdoutData, "ts_ms": 1700000003000, "timestamp": time.UnixMilli(1700000003000).UTC()},
				},
			},
			"stderr": map[string]any{
				"next_since": 0,
				"segments":   []map[string]any{},
			},
		})

	case r.Method == http.MethodPost && r.URL.Path == "/compute/v1/sandboxes/sb_123/files":
		mr, err := r.MultipartReader()
		if err != nil {
			writeResp(http.StatusBadRequest, map[string]any{"error": "bad_multipart"})
			return
		}
		part, err := mr.NextPart()
		if err != nil {
			writeResp(http.StatusBadRequest, map[string]any{"error": "missing_file"})
			return
		}
		data, _ := io.ReadAll(part)
		sum := sha256.Sum256(data)
		mg.mu.Lock()
		mg.uploadedFiles[r.Header.Get("X-BB-File-Path")] = data
		mg.mu.Unlock()
		writeResp(http.StatusOK, map[string]any{
			"size":   len(data),
			"sha256": hex.EncodeToString(sum[:]),
		})

	case r.Method == http.MethodGet && r.URL.Path == "/compute/v1/sandboxes/sb_123/files":
		mg.mu.Lock()
		data := mg.uploadedFiles[r.URL.Query().Get("path")]
		mg.mu.Unlock()
		if data == nil {
			data = []byte("downloaded content\n")
		}
		sum := sha256.Sum256(data)
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		p1, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/octet-stream"}})
		_, _ = p1.Write(data)
		p2, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/json"}})
		_ = json.NewEncoder(p2).Encode(map[string]any{"size": len(data), "sha256": hex.EncodeToString(sum[:])})
		_ = mw.Close()
		w.Header().Set("Content-Type", "multipart/mixed; boundary="+mw.Boundary())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())

	case r.Method == http.MethodPost && r.URL.Path == "/compute/v1/sandboxes/sb_123/network":
		var req struct {
			Network      string   `json:"network"`
			AllowedHosts []string `json:"allowed_hosts"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mg.mu.Lock()
		mg.sandboxNetwork = req.Network
		mg.allowedHosts = req.AllowedHosts
		mg.mu.Unlock()
		writeResp(http.StatusOK, map[string]any{
			"sandbox_id":    "sb_123",
			"network":       req.Network,
			"allowed_hosts": req.AllowedHosts,
		})

	case r.Method == http.MethodPost && r.URL.Path == "/compute/v1/sandboxes/sb_123/stop":
		writeResp(http.StatusOK, map[string]any{"sandbox_id": "sb_123", "state": "terminating"})

	case r.Method == http.MethodPost && r.URL.Path == "/v1/nodes/enroll-ticket":
		var req struct {
			Name    string `json:"name"`
			Project string `json:"project"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		proj := req.Project
		if proj == "" {
			proj = "default"
		}
		writeResp(http.StatusOK, map[string]any{
			"node_id":       "node_01",
			"name":          req.Name,
			"organization":  "bakelab",
			"project":       proj,
			"zone":          "sg",
			"endpoint":      "https://node.example.net",
			"enroll_ticket": "bbe_test_ticket_0123456789",
			"expires_at_ms": 1800000000000,
		})

	case r.Method == http.MethodGet && r.URL.Path == "/v1/nodes":
		writeResp(http.StatusOK, map[string]any{
			"items": []map[string]any{
				{
					"node_id":      "node_01",
					"name":         "gpu-worker-1",
					"organization": "bakelab",
					"zone":         "sg",
					"online":       true,
					"vcpus":        64,
					"memory_mb":    262144,
					"projects":     []string{"default"},
					"gpus":         []map[string]any{{"model": "rtx5080", "count": 4}},
					"boxes":        []map[string]any{},
				},
			},
		})

	default:
		writeResp(http.StatusNotFound, map[string]any{"error": "not_found", "message": r.Method + " " + r.URL.Path})
	}
}

func runCLI(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := newRootCmd()
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return outBuf.String(), errBuf.String(), err
}

func setupCLIEnv(t *testing.T, baseURL, apiKey string) string {
	t.Helper()
	cfgDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("RSIBOX_API_URL", baseURL)
	t.Setenv("RSIBOX_API_KEY", apiKey)
	t.Setenv("RSIBOX_PROJECT", "")
	return cfgDir
}

func TestVersionAndInvokedAs(t *testing.T) {
	t.Setenv("RSIBOX_INVOKED_AS", "rsi")
	out, _, err := runCLI(t, "version")
	if err != nil {
		t.Fatalf("version error: %v", err)
	}
	if strings.TrimSpace(out) != version {
		t.Fatalf("version = %q, want %q", strings.TrimSpace(out), version)
	}

	out, _, err = runCLI(t, "--version")
	if err != nil {
		t.Fatalf("--version error: %v", err)
	}
	if strings.TrimSpace(out) != version {
		t.Fatalf("--version = %q, want %q", strings.TrimSpace(out), version)
	}

	cmd := newRootCmd()
	if cmd.Use != "rsi" {
		t.Fatalf("root Use = %q, want rsi", cmd.Use)
	}
}

func TestDeviceLoginLogoutAndDoctor(t *testing.T) {
	mg := newMockGateway(t)
	setupCLIEnv(t, mg.server.URL, "")

	prevDef := deviceDefaultPollInterval
	prevMin := devicePollMinInterval
	deviceDefaultPollInterval = 5 * time.Millisecond
	devicePollMinInterval = 5 * time.Millisecond
	t.Cleanup(func() {
		deviceDefaultPollInterval = prevDef
		devicePollMinInterval = prevMin
	})

	out, errOut, err := runCLI(t, "login")
	if err != nil {
		t.Fatalf("login failed: %v (stderr=%s)", err, errOut)
	}
	if !strings.Contains(errOut, "ABCD-1234") {
		t.Fatalf("expected user code on stderr, got: %q", errOut)
	}
	if !strings.Contains(out, "Signed in to "+mg.server.URL) {
		t.Fatalf("unexpected login stdout: %q", out)
	}

	// Verify session saved & doctor --json passes.
	docOut, _, err := runCLI(t, "doctor", "--json")
	if err != nil {
		t.Fatalf("doctor --json failed: %v (out=%s)", err, docOut)
	}
	var report doctorReport
	if err := json.Unmarshal([]byte(docOut), &report); err != nil {
		t.Fatalf("parse doctor JSON: %v", err)
	}
	if !report.OK {
		t.Fatalf("expected doctor OK=true, got %+v", report)
	}

	// Logout revokes and removes session.
	out, _, err = runCLI(t, "logout")
	if err != nil {
		t.Fatalf("logout failed: %v", err)
	}
	if !strings.Contains(out, "Signed out") {
		t.Fatalf("unexpected logout output: %q", out)
	}
	mg.mu.Lock()
	signedOut := mg.signedOut
	mg.mu.Unlock()
	if !signedOut {
		t.Fatal("expected /api/auth/sign-out to be called")
	}

	// Doctor without credentials fails with exit code 1.
	_, _, err = runCLI(t, "doctor", "--json")
	var ee *exitError
	if !errors.As(err, &ee) || ee.code != 1 {
		t.Fatalf("expected doctor exit code 1 when logged out, got: %v", err)
	}
}

func TestProjectsCommands(t *testing.T) {
	mg := newMockGateway(t)
	setupCLIEnv(t, mg.server.URL, testAPIKey)

	out, _, err := runCLI(t, "project", "list", "--json")
	if err != nil {
		t.Fatalf("project list failed: %v", err)
	}
	if !strings.Contains(out, `"ml-lab"`) {
		t.Fatalf("unexpected project list JSON: %s", out)
	}

	out, _, err = runCLI(t, "project", "use", "ml-lab")
	if err != nil {
		t.Fatalf("project use failed: %v", err)
	}
	if !strings.Contains(out, "ml-lab") {
		t.Fatalf("unexpected project use output: %q", out)
	}

	// Offers should pick up saved default project ml-lab.
	out, _, err = runCLI(t, "project", "offers", "--json")
	if err != nil {
		t.Fatalf("project offers failed: %v", err)
	}
	var offers map[string]any
	if err := json.Unmarshal([]byte(out), &offers); err != nil {
		t.Fatalf("parse offers JSON: %v", err)
	}
	if offers["project"] != "ml-lab" {
		t.Fatalf("offers.project = %v, want ml-lab", offers["project"])
	}
}

func TestBoxLifecycleAndFileTransfer(t *testing.T) {
	mg := newMockGateway(t)
	setupCLIEnv(t, mg.server.URL, testAPIKey)

	// Create + wait
	out, _, err := runCLI(t, "box", "create", "--name", "demo-box", "--accelerator", "rtx5080:1",
		"--cores", "2", "--memory", "4GiB", "--disk", "50GiB", "--life", "2h",
		"--ingress-port", "8888", "--idempotency-key", "create-key-1", "--json")
	if err != nil {
		t.Fatalf("box create failed: %v", err)
	}
	if !strings.Contains(out, `"sb_new_1"`) || !strings.Contains(out, `"running"`) {
		t.Fatalf("unexpected box create JSON: %s", out)
	}

	// List
	out, _, err = runCLI(t, "box", "ls", "--state", "running", "--limit", "10", "--json")
	if err != nil {
		t.Fatalf("box ls failed: %v", err)
	}
	if !strings.Contains(out, `"sb_123"`) {
		t.Fatalf("unexpected box ls JSON: %s", out)
	}

	// Get
	out, _, err = runCLI(t, "box", "get", "sb_123", "--json")
	if err != nil {
		t.Fatalf("box get failed: %v", err)
	}
	if !strings.Contains(out, `"sb_123"`) {
		t.Fatalf("unexpected box get JSON: %s", out)
	}

	// GPU & events
	out, _, err = runCLI(t, "box", "gpu", "sb_123", "--json")
	if err != nil || !strings.Contains(out, `"rtx5080"`) {
		t.Fatalf("box gpu failed: err=%v out=%s", err, out)
	}
	out, _, err = runCLI(t, "box", "events", "sb_123", "--json")
	if err != nil || !strings.Contains(out, `"running"`) {
		t.Fatalf("box events failed: err=%v out=%s", err, out)
	}

	// Exec foreground + detached + logs
	out, _, err = runCLI(t, "box", "exec", "--cwd", "/tmp", "--env", "FOO=bar", "sb_123", "--", "echo", "hi")
	if err != nil || !strings.Contains(out, "hello from sandbox") {
		t.Fatalf("box exec failed: err=%v out=%q", err, out)
	}
	out, _, err = runCLI(t, "box", "exec", "-d", "--json", "sb_123", "--", "sleep", "1")
	if err != nil || !strings.Contains(out, `"exec_1"`) {
		t.Fatalf("box exec -d failed: err=%v out=%s", err, out)
	}
	out, _, err = runCLI(t, "box", "logs", "-f", "--json", "exec_1")
	if err != nil || !strings.Contains(out, "hello from sandbox") {
		t.Fatalf("box logs failed: err=%v out=%s", err, out)
	}

	// Upload + Download roundtrip
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "in.txt")
	dstFile := filepath.Join(tmpDir, "out.txt")
	payload := []byte("rsibox cli transfer test payload\n")
	if err := os.WriteFile(srcFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, err = runCLI(t, "box", "upload", "--mode", "0644", "sb_123", srcFile, "tmp/in.txt")
	if err != nil || !strings.Contains(out, "Uploaded") {
		t.Fatalf("box upload failed: err=%v out=%q", err, out)
	}
	out, _, err = runCLI(t, "box", "download", "sb_123", "tmp/in.txt", dstFile)
	if err != nil || !strings.Contains(out, "Downloaded") {
		t.Fatalf("box download failed: err=%v out=%q", err, out)
	}
	got, err := os.ReadFile(dstFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded bytes = %q, want %q (err=%v)", got, payload, err)
	}

	// Network + Stop
	out, _, err = runCLI(t, "box", "network", "sb_123", "--network", "gateway", "--allow-host", "pypi.org", "--wait", "--json")
	if err != nil || !strings.Contains(out, `"pypi.org"`) {
		t.Fatalf("box network failed: err=%v out=%s", err, out)
	}
	out, _, err = runCLI(t, "box", "stop", "sb_123", "--json")
	if err != nil || !strings.Contains(out, `"terminating"`) {
		t.Fatalf("box stop failed: err=%v out=%s", err, out)
	}
}

func TestJupyterCreateAndAttachJSON(t *testing.T) {
	mg := newMockGateway(t)
	setupCLIEnv(t, mg.server.URL, testAPIKey)

	// Create new box + bootstrap Jupyter
	out, _, err := runCLI(t, "jupyter", "--json", "--no-browser", "--cores", "2", "--memory", "4GiB", "--disk", "50GiB")
	if err != nil {
		t.Fatalf("jupyter create failed: %v", err)
	}
	var createdOut jupyterOutput
	if err := json.Unmarshal([]byte(out), &createdOut); err != nil {
		t.Fatalf("parse jupyter JSON: %v (raw=%s)", err, out)
	}
	if createdOut.BoxID != "sb_new_1" || !createdOut.Created || createdOut.Port != 8888 ||
		createdOut.Region != "sg" || createdOut.Workspace != "/root/workspace" ||
		createdOut.Token != mg.jupyterToken ||
		!strings.HasPrefix(createdOut.URL, "https://") || !strings.HasPrefix(createdOut.WSURL, "wss://") {
		t.Fatalf("unexpected jupyter create output: %+v", createdOut)
	}

	// Attach to existing box
	out, _, err = runCLI(t, "jupyter", "sb_123", "--json", "--no-browser")
	if err != nil {
		t.Fatalf("jupyter attach failed: %v", err)
	}
	var attachOut jupyterOutput
	if err := json.Unmarshal([]byte(out), &attachOut); err != nil {
		t.Fatalf("parse jupyter attach JSON: %v", err)
	}
	if attachOut.BoxID != "sb_123" || attachOut.Created || attachOut.Token != mg.jupyterToken {
		t.Fatalf("unexpected jupyter attach output: %+v", attachOut)
	}
}

func TestEnrollAndNodesList(t *testing.T) {
	mg := newMockGateway(t)
	setupCLIEnv(t, mg.server.URL, testAPIKey)

	out, _, err := runCLI(t, "enroll", "gpu-worker-1", "--print-command", "--project", "ml-lab")
	if err != nil {
		t.Fatalf("enroll failed: %v", err)
	}
	if !strings.Contains(out, "node_01") || !strings.Contains(out, "bbe_test_ticket_0123456789") || !strings.Contains(out, "rsibox") {
		t.Fatalf("unexpected enroll output:\n%s", out)
	}

	out, _, err = runCLI(t, "nodes", "list", "--json")
	if err != nil {
		t.Fatalf("nodes list --json failed: %v", err)
	}
	if !strings.Contains(out, `"gpu-worker-1"`) || !strings.Contains(out, `"rtx5080"`) {
		t.Fatalf("unexpected nodes list JSON:\n%s", out)
	}
}

func TestBoxDirectFileTransfer(t *testing.T) {
	const putToken = "cli_direct_put_ticket_01"
	const getToken = "cli_direct_get_ticket_02"

	var (
		mu             sync.Mutex
		stored         []byte
		nodePutCalls   int
		nodeGetCalls   int
		gwLegacyCalls  int
	)

	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Authorization"), testAPIKey) {
			t.Errorf("CLI leaked RSIBox API key to direct node")
		}
		if r.Header.Get("X-Breadboard-Project") != "" {
			t.Errorf("CLI leaked X-Breadboard-Project to direct node")
		}
		switch r.Method {
		case http.MethodPut:
			if r.Header.Get("Authorization") != "Bearer "+putToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, _ := io.ReadAll(r.Body)
			sum := sha256.Sum256(body)
			mu.Lock()
			stored = body
			nodePutCalls++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"size": len(body), "sha256": hex.EncodeToString(sum[:])})
		case http.MethodGet:
			if r.Header.Get("Authorization") != "Bearer "+getToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			data := append([]byte(nil), stored...)
			nodeGetCalls++
			mu.Unlock()
			sum := sha256.Sum256(data)
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			p1, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/octet-stream"}})
			_, _ = p1.Write(data)
			p2, _ := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {"application/json"}})
			_ = json.NewEncoder(p2).Encode(map[string]any{"size": len(data), "sha256": hex.EncodeToString(sum[:])})
			_ = mw.Close()
			w.Header().Set("Content-Type", "multipart/mixed; boundary="+mw.Boundary())
			_, _ = w.Write(buf.Bytes())
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(nodeSrv.Close)

	gwSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/compute/v1/sandboxes/sb_dir/files/direct-transfer" {
			var req struct {
				Op string `json:"op"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			tok, method := putToken, "PUT"
			if req.Op == "get" {
				tok, method = getToken, "GET"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"available": true,
				"url":       nodeSrv.URL + "/v1/direct-file",
				"method":    method,
				"token":     tok,
			})
			return
		}
		if r.URL.Path == "/compute/v1/sandboxes/sb_dir/files" {
			mu.Lock()
			gwLegacyCalls++
			mu.Unlock()
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(gwSrv.Close)

	setupCLIEnv(t, gwSrv.URL, testAPIKey)
	t.Setenv("RSIBOX_PROJECT", "default")

	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "direct.bin")
	dstFile := filepath.Join(tmpDir, "downloaded.bin")
	payload := []byte("cli direct-first payload bytes\n")
	if err := os.WriteFile(srcFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}

	out, _, err := runCLI(t, "box", "upload", "--mode", "0644", "sb_dir", srcFile, "tmp/direct.bin")
	if err != nil || !strings.Contains(out, "Uploaded") {
		t.Fatalf("box upload direct failed: err=%v out=%q", err, out)
	}
	out, _, err = runCLI(t, "box", "download", "sb_dir", "tmp/direct.bin", dstFile)
	if err != nil || !strings.Contains(out, "Downloaded") {
		t.Fatalf("box download direct failed: err=%v out=%q", err, out)
	}
	got, err := os.ReadFile(dstFile)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded bytes = %q, want %q (err=%v)", got, payload, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if nodePutCalls != 1 || nodeGetCalls != 1 || gwLegacyCalls != 0 {
		t.Fatalf("unexpected call counts: nodePut=%d nodeGet=%d gwLegacy=%d", nodePutCalls, nodeGetCalls, gwLegacyCalls)
	}
}
