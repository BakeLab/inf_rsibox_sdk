package rsibox

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultBaseURL is the production RSIBox gateway origin.
const DefaultBaseURL = "https://rsibox.ai"

var (
	accountIDPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	projectSlugPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}$`)
	idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

type savedSession struct {
	AccessToken string `json:"access_token"`
	ExpiresAt   int64  `json:"expires_at"`
	Account     string `json:"account,omitempty"`
}

type resolvedConfig struct {
	BaseURL string
	Token   string
	Project string
}

func resolveOrigin(raw string) (string, error) {
	if raw == "" {
		raw = os.Getenv("RSIBOX_API_URL")
	}
	if raw == "" {
		raw = DefaultBaseURL
	}
	u, err := url.Parse(strings.TrimSpace(raw))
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
		if !isLoopbackHost(u.Hostname()) {
			return "", errors.New("RSIBOX_API_URL must use HTTPS except on loopback hosts")
		}
	default:
		return "", errors.New("RSIBOX_API_URL must use https (or http on loopback hosts)")
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func tokenValid(token string) bool {
	if token == "" {
		return false
	}
	for _, r := range token {
		if r < '!' || r > '~' {
			return false
		}
	}
	return true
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
		return "", errors.New("XDG_CONFIG_HOME must be absolute")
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

func readSessionFile(origin string) (savedSession, error) {
	path, err := stateFilePath("session", origin)
	if err != nil {
		return savedSession{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return savedSession{}, fmt.Errorf("no RSIBox credentials found; run rsibox login or set RSIBOX_API_KEY: %w", err)
	}
	if err != nil {
		return savedSession{}, fmt.Errorf("cannot read RSIBox session: %w", err)
	}
	var session savedSession
	if json.Unmarshal(data, &session) != nil || !tokenValid(session.AccessToken) {
		return savedSession{}, errors.New("invalid RSIBox session; run rsibox login")
	}
	if user, org, ok := strings.Cut(session.Account, "/"); session.Account != "" &&
		(!ok || !accountIDPattern.MatchString(user) || !accountIDPattern.MatchString(org)) {
		session.Account = ""
	}
	return session, nil
}

func projectScope(origin string, session savedSession) string {
	if session.Account == "" {
		return origin + "\x00" + session.AccessToken
	}
	return origin + "\x00account\x00" + session.Account
}

func readSavedProject(scope string) (string, error) {
	path, err := stateFilePath("project", scope)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("cannot read saved RSIBox project: %w", err)
	}
	var slug string
	if json.Unmarshal(data, &slug) != nil || !projectSlugPattern.MatchString(slug) {
		return "", errors.New("invalid saved RSIBox project; choose one with rsibox project use SLUG")
	}
	return slug, nil
}

func resolveConfig(baseURL, token, project string) (resolvedConfig, error) {
	origin, err := resolveOrigin(baseURL)
	if err != nil {
		return resolvedConfig{}, err
	}

	var scope string
	switch {
	case token != "":
		if !tokenValid(token) {
			return resolvedConfig{}, errors.New("invalid RSIBox API token")
		}
		scope = origin + "\x00" + token
	case os.Getenv("RSIBOX_API_KEY") != "":
		token = os.Getenv("RSIBOX_API_KEY")
		if !tokenValid(token) {
			return resolvedConfig{}, errors.New("invalid RSIBOX_API_KEY")
		}
		scope = origin + "\x00" + token
	default:
		session, err := readSessionFile(origin)
		if err != nil {
			return resolvedConfig{}, err
		}
		token = session.AccessToken
		scope = projectScope(origin, session)
	}

	if project == "" {
		project = os.Getenv("RSIBOX_PROJECT")
	}
	if project == "" {
		saved, err := readSavedProject(scope)
		if err != nil {
			return resolvedConfig{}, err
		}
		project = saved
	}
	if project != "" && !projectSlugPattern.MatchString(project) {
		return resolvedConfig{}, fmt.Errorf("invalid project slug %q", project)
	}

	return resolvedConfig{
		BaseURL: origin,
		Token:   token,
		Project: project,
	}, nil
}
