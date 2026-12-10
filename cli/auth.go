package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	rsibox "github.com/BakeLab/inf_rsibox_sdk/go"
	"github.com/spf13/cobra"
)

const (
	deviceClientID  = "rsibox-cli"
	deviceCodeGrant = "urn:ietf:params:oauth:grant-type:device_code"
)

var (
	accountIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	projectSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}$`)
	userCodeRe    = regexp.MustCompile(`^[A-Za-z0-9-]{4,32}$`)

	// deviceDefaultPollInterval and devicePollMinInterval can be lowered in tests.
	deviceDefaultPollInterval = 5 * time.Second
	devicePollMinInterval     = time.Second
)

type savedSession struct {
	AccessToken string `json:"access_token"`
	ExpiresAt   int64  `json:"expires_at"`
	Account     string `json:"account,omitempty"`
}

func resolveOrigin() (string, error) {
	raw := strings.TrimSpace(os.Getenv("RSIBOX_API_URL"))
	if raw == "" {
		raw = rsibox.DefaultBaseURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("RSIBOX_API_URL must be an HTTPS gateway origin (HTTP is allowed on loopback hosts)")
	}
	if u.EscapedPath() != "" && u.EscapedPath() != "/" {
		return "", errors.New("RSIBOX_API_URL must be an origin without a path")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("RSIBOX_API_URL must use HTTPS except on loopback hosts")
		}
	default:
		return "", errors.New("RSIBOX_API_URL must use https (or http on loopback hosts)")
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

func rsiboxConfigDir() (string, error) {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".config")
	}
	if !filepath.IsAbs(base) {
		return "", errors.New("XDG_CONFIG_HOME must be an absolute path")
	}
	return filepath.Join(base, "rsibox"), nil
}

func stateFilePath(kind, scope string) (string, error) {
	dir, err := rsiboxConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%x.json", kind, sha256.Sum256([]byte(scope)))), nil
}

func tokenValid(tok string) bool {
	if tok == "" {
		return false
	}
	for _, r := range tok {
		if r < '!' || r > '~' {
			return false
		}
	}
	return true
}

func readSession(origin string) (savedSession, error) {
	path, err := stateFilePath("session", origin)
	if err != nil {
		return savedSession{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return savedSession{}, err
	}
	var s savedSession
	if json.Unmarshal(data, &s) != nil || !tokenValid(s.AccessToken) {
		return savedSession{}, errors.New("invalid RSIBox session; run rsibox login")
	}
	if user, org, ok := strings.Cut(s.Account, "/"); s.Account != "" &&
		(!ok || !accountIDRe.MatchString(user) || !accountIDRe.MatchString(org)) {
		s.Account = ""
	}
	return s, nil
}

func currentProjectScope(origin string) (string, error) {
	if key := os.Getenv("RSIBOX_API_KEY"); key != "" {
		return origin + "\x00" + key, nil
	}
	s, err := readSession(origin)
	if err != nil {
		return "", err
	}
	if s.Account != "" {
		return origin + "\x00account\x00" + s.Account, nil
	}
	return origin + "\x00" + s.AccessToken, nil
}

func readSavedProject(origin string) (string, error) {
	scope, err := currentProjectScope(origin)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	path, err := stateFilePath("project", scope)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var slug string
	if json.Unmarshal(data, &slug) != nil || !projectSlugRe.MatchString(slug) {
		return "", errors.New("invalid saved project; run rsibox project use <slug>")
	}
	return slug, nil
}

func writePrivateJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".rsibox-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type authAPIError struct {
	status int
	code   string
	detail string
}

func (e *authAPIError) Error() string {
	if e.detail != "" {
		return fmt.Sprintf("%s (HTTP %d): %s", e.code, e.status, e.detail)
	}
	return fmt.Sprintf("%s (HTTP %d)", e.code, e.status)
}

func authPostJSON(ctx context.Context, hc *http.Client, origin, path, bearer string, body, out any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "rsibox-cli/"+version)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		if out == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			return nil
		}
		return json.NewDecoder(res.Body).Decode(out)
	}
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 8192))
	var parsed struct {
		Error            json.RawMessage `json:"error"`
		ErrorDescription string          `json:"error_description"`
		Detail           string          `json:"detail"`
		Message          string          `json:"message"`
	}
	ae := &authAPIError{status: res.StatusCode, code: "gateway_error"}
	if json.Unmarshal(raw, &parsed) == nil {
		var flat string
		if len(parsed.Error) > 0 && json.Unmarshal(parsed.Error, &flat) == nil && flat != "" {
			ae.code = strings.TrimSpace(flat)
		} else {
			var nested struct {
				Code   string `json:"code"`
				Detail string `json:"detail"`
			}
			if len(parsed.Error) > 0 && json.Unmarshal(parsed.Error, &nested) == nil {
				if nested.Code != "" {
					ae.code = strings.TrimSpace(nested.Code)
				}
				ae.detail = strings.TrimSpace(nested.Detail)
			}
		}
		if ae.detail == "" {
			for _, cand := range []string{parsed.ErrorDescription, parsed.Detail, parsed.Message} {
				if strings.TrimSpace(cand) != "" {
					ae.detail = strings.TrimSpace(cand)
					break
				}
			}
		}
	}
	return ae
}

func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

func loginCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "login",
		Short: "Sign in with a browser (OAuth Device Flow) or verify RSIBOX_API_KEY",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if os.Getenv("RSIBOX_API_KEY") != "" {
				c, err := rsibox.NewClient()
				if err != nil {
					return err
				}
				if _, err := c.ListProjects(ctx); err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "Authenticated with RSIBOX_API_KEY")
				return err
			}

			origin, err := resolveOrigin()
			if err != nil {
				return err
			}
			session, err := runDeviceLogin(ctx, origin, cmd.ErrOrStderr())
			if err != nil {
				return err
			}

			// Fetch account identity so project preferences persist across re-logins.
			if c, err := rsibox.NewClient(rsibox.WithBaseURL(origin), rsibox.WithAPIKey(session.AccessToken)); err == nil {
				if me, err := c.GetMe(ctx); err == nil && accountIDRe.MatchString(me.User.Id) && accountIDRe.MatchString(me.Organization.Id) {
					session.Account = me.User.Id + "/" + me.Organization.Id
				}
			}

			path, err := stateFilePath("session", origin)
			if err != nil {
				return err
			}
			if err := writePrivateJSON(path, session); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Signed in to "+origin)
			return err
		},
	}
}

func runDeviceLogin(ctx context.Context, origin string, errOut io.Writer) (savedSession, error) {
	hc := &http.Client{Timeout: 30 * time.Second}
	var device struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
	}
	err := authPostJSON(ctx, hc, origin, "/api/auth/device/code", "", map[string]string{
		"client_id": deviceClientID,
	}, &device)
	if err != nil {
		return savedSession{}, err
	}
	if !sameOrigin(device.VerificationURI, origin) || !userCodeRe.MatchString(device.UserCode) ||
		device.DeviceCode == "" || device.ExpiresIn <= 0 || device.ExpiresIn > 86400 ||
		device.Interval < 0 || device.Interval > device.ExpiresIn {
		return savedSession{}, errors.New("invalid RSIBox device authorization response")
	}

	if _, err := fmt.Fprintf(errOut, "Open %s and enter code %s\n", device.VerificationURI, device.UserCode); err != nil {
		return savedSession{}, err
	}

	pollCtx, cancel := context.WithTimeout(ctx, time.Duration(device.ExpiresIn)*time.Second)
	defer cancel()

	interval := time.Duration(device.Interval) * time.Second
	if interval == 0 {
		interval = deviceDefaultPollInterval
	}
	if interval < devicePollMinInterval {
		interval = devicePollMinInterval
	}

	reqBody := map[string]string{
		"client_id":   deviceClientID,
		"grant_type":  deviceCodeGrant,
		"device_code": device.DeviceCode,
	}
	for {
		timer := time.NewTimer(interval)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			if errors.Is(pollCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				return savedSession{}, errors.New("device code expired; run rsibox login again")
			}
			return savedSession{}, pollCtx.Err()
		case <-timer.C:
		}

		var grant struct {
			AccessToken string `json:"access_token"`
			TokenType   string `json:"token_type"`
			ExpiresIn   int64  `json:"expires_in"`
		}
		err := authPostJSON(pollCtx, hc, origin, "/api/auth/device/token", "", reqBody, &grant)
		var ae *authAPIError
		if errors.As(err, &ae) && ae.status == http.StatusBadRequest {
			switch ae.code {
			case "authorization_pending":
				continue
			case "slow_down":
				interval += 5 * time.Second
				continue
			}
		}
		if err != nil {
			return savedSession{}, err
		}
		if !tokenValid(grant.AccessToken) || strings.HasPrefix(grant.AccessToken, "rsi_") ||
			!strings.EqualFold(grant.TokenType, "Bearer") || grant.ExpiresIn <= 0 || grant.ExpiresIn > 366*86400 {
			return savedSession{}, errors.New("invalid RSIBox session token response")
		}
		return savedSession{
			AccessToken: grant.AccessToken,
			ExpiresAt:   time.Now().Unix() + grant.ExpiresIn,
		}, nil
	}
}

func logoutCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Sign out and remove the saved gateway session",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			origin, err := resolveOrigin()
			if err != nil {
				return err
			}
			path, err := stateFilePath("session", origin)
			if err != nil {
				return err
			}
			session, readErr := readSession(origin)
			var revokeErr error
			if readErr == nil {
				revokeCtx, cancel := context.WithTimeout(cmd.Context(), 15*time.Second)
				defer cancel()
				hc := &http.Client{Timeout: 15 * time.Second}
				err := authPostJSON(revokeCtx, hc, origin, "/api/auth/sign-out", session.AccessToken, struct{}{}, nil)
				var ae *authAPIError
				if err != nil && !(errors.As(err, &ae) && ae.status == http.StatusUnauthorized) {
					revokeErr = err
				}
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if revokeErr != nil {
				return fmt.Errorf("removed local session for %s, but gateway sign-out failed: %w", origin, revokeErr)
			}
			if errors.Is(readErr, os.ErrNotExist) {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "No saved session for "+origin)
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Signed out of "+origin)
			return err
		},
	}
}

type doctorCheck struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	Detail    string `json:"detail"`
	LatencyMs *int64 `json:"latency_ms,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

type doctorReport struct {
	OK     bool          `json:"ok"`
	Checks []doctorCheck `json:"checks"`
}

func doctorCommand(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Diagnose CLI configuration, authentication, API connectivity, and project",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			checks := runDoctorChecks(cmd.Context(), a)
			report := doctorReport{
				OK:     !slices.ContainsFunc(checks, func(c doctorCheck) bool { return c.Status == "fail" }),
				Checks: checks,
			}
			if asJSON {
				if err := writeJSON(cmd.OutOrStdout(), report); err != nil {
					return err
				}
			} else {
				badges := map[string]string{"ok": "[OK]  ", "warn": "[WARN]", "fail": "[FAIL]"}
				for _, c := range report.Checks {
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %-8s %s\n", badges[c.Status], c.Name, c.Detail); err != nil {
						return err
					}
					if c.Hint != "" && c.Status != "ok" {
						if _, err := fmt.Fprintf(cmd.OutOrStdout(), "       Hint: %s\n", c.Hint); err != nil {
							return err
						}
					}
				}
			}
			if !report.OK {
				return &exitError{code: 1}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output diagnostics as JSON")
	return cmd
}

func runDoctorChecks(ctx context.Context, a *app) []doctorCheck {
	bin := invokedName()
	checks := []doctorCheck{
		{
			Name:   "cli",
			Status: "ok",
			Detail: fmt.Sprintf("%s %s (%s %s/%s)", bin, version, runtime.Version(), runtime.GOOS, runtime.GOARCH),
		},
	}

	origin, originErr := resolveOrigin()
	cfgDir, cfgErr := rsiboxConfigDir()
	if originErr != nil {
		return append(checks,
			doctorCheck{Name: "config", Status: "fail", Detail: originErr.Error(), Hint: "Set RSIBOX_API_URL to https://rsibox.ai or unset it"},
			doctorCheck{Name: "auth", Status: "fail", Detail: "skipped (invalid API URL)", Hint: "Fix RSIBOX_API_URL and retry"},
			doctorCheck{Name: "api", Status: "fail", Detail: "skipped (invalid API URL)"},
			doctorCheck{Name: "project", Status: "warn", Detail: "skipped (invalid API URL)"},
		)
	}
	if cfgErr != nil {
		checks = append(checks, doctorCheck{Name: "config", Status: "fail", Detail: cfgErr.Error(), Hint: "Set XDG_CONFIG_HOME to an absolute path or unset it"})
	} else {
		checks = append(checks, doctorCheck{Name: "config", Status: "ok", Detail: fmt.Sprintf("%s (config: %s)", origin, cfgDir)})
	}

	c, err := a.client()
	if err != nil {
		return append(checks,
			doctorCheck{Name: "auth", Status: "fail", Detail: err.Error(), Hint: fmt.Sprintf("Run '%s login' or set RSIBOX_API_KEY", bin)},
			doctorCheck{Name: "api", Status: "fail", Detail: "skipped (no credentials)"},
			doctorCheck{Name: "project", Status: "warn", Detail: "skipped (no credentials)"},
		)
	}

	// Auth check: GET /v1/me
	start := time.Now()
	me, meErr := c.GetMe(ctx)
	meMs := time.Since(start).Milliseconds()
	if meErr != nil {
		checks = append(checks, doctorCheck{
			Name: "auth", Status: "fail", Detail: meErr.Error(), LatencyMs: &meMs,
			Hint: fmt.Sprintf("Run '%s login' or verify RSIBOX_API_KEY", bin),
		})
	} else {
		checks = append(checks, doctorCheck{
			Name: "auth", Status: "ok",
			Detail:    fmt.Sprintf("%s (%s via %s)", me.User.Email, me.Organization.Slug, me.Via),
			LatencyMs: &meMs,
		})
	}

	// API check: GET /compute/healthz
	start = time.Now()
	health, healthErr := c.ComputeHealth(ctx)
	healthMs := time.Since(start).Milliseconds()
	if healthErr != nil {
		checks = append(checks, doctorCheck{Name: "api", Status: "fail", Detail: healthErr.Error(), LatencyMs: &healthMs})
	} else if !health.Ok {
		checks = append(checks, doctorCheck{Name: "api", Status: "fail", Detail: "compute gateway reported ok=false", LatencyMs: &healthMs})
	} else {
		checks = append(checks, doctorCheck{Name: "api", Status: "ok", Detail: fmt.Sprintf("healthy (%dms)", healthMs), LatencyMs: &healthMs})
	}

	// Project check: GET /v1/projects
	projects, projErr := c.ListProjects(ctx)
	if projErr != nil {
		checks = append(checks, doctorCheck{Name: "project", Status: "warn", Detail: "could not list projects: " + projErr.Error()})
		return checks
	}
	active := c.Project()
	if active == "" {
		checks = append(checks, doctorCheck{
			Name: "project", Status: "warn",
			Detail: fmt.Sprintf("no default project selected (%d accessible)", len(projects.Items)),
			Hint:   fmt.Sprintf("Run '%s project use <slug>' (see '%s project list')", bin, bin),
		})
		return checks
	}
	found := false
	for _, p := range projects.Items {
		if p.Slug == active {
			found = true
			break
		}
	}
	if !found {
		checks = append(checks, doctorCheck{
			Name: "project", Status: "fail",
			Detail: fmt.Sprintf("project %q not found or not accessible", active),
			Hint:   fmt.Sprintf("Run '%s project list' to see accessible projects", bin),
		})
	} else {
		checks = append(checks, doctorCheck{Name: "project", Status: "ok", Detail: active})
	}
	return checks
}
