package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	rsibox "github.com/BakeLab/inf_rsibox_sdk/go"
	"github.com/BakeLab/inf_rsibox_sdk/go/gen"
	"github.com/spf13/cobra"
)

//go:embed jupyter_remote.sh
var jupyterRemoteScript string

const (
	defaultJupyterPort      = 8888
	defaultJupyterWorkspace = "/root/workspace"
	jupyterReadyPrefix      = "RSIBOX_JUPYTER_READY "
	jupyterBootstrapTimeout = 600
	jupyterTunnelWaitMax    = 15 * time.Second
	jupyterTunnelPollDelay  = 500 * time.Millisecond
)

var (
	jupyterTokenRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	tunnelHostRe   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

type jupyterOutput struct {
	BoxID      string `json:"box_id"`
	URL        string `json:"url"`
	WSURL      string `json:"ws_url"`
	Token      string `json:"token"`
	TunnelHost string `json:"tunnel_host"`
	Port       int    `json:"port"`
	Region     string `json:"region,omitempty"`
	Workspace  string `json:"workspace"`
	Created    bool   `json:"created"`
}

type jupyterReadyPayload struct {
	Token  string `json:"token"`
	Reused bool   `json:"reused"`
}

func jupyterCommand(a *app) *cobra.Command {
	var (
		name           string
		accelerator    string
		cores          int
		memorySpec     string
		memoryMB       int64
		diskSpec       string
		diskMB         int64
		life           string
		allowCIDRs     []string
		idempotencyKey string
		port           int
		workspace      string
		noInstall      bool
		noBrowser      bool
		asJSON         bool
	)

	createOnlyFlags := []string{
		"name", "accelerator", "cores", "memory", "memory-mb", "disk", "disk-mb",
		"life", "allow-cidr", "idempotency-key",
	}

	cmd := &cobra.Command{
		Use:   "jupyter [BOX_ID]",
		Short: "Start or attach to a headless Jupyter server in a Box",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if port < 1 || port > 65535 {
				return fmt.Errorf("--port must be between 1 and 65535")
			}
			if workspace == "" || strings.ContainsAny(workspace, "\\\x00\r\n") {
				return errors.New("--workspace must be a clean absolute POSIX path")
			}
			workspace = path.Clean(workspace)
			if !strings.HasPrefix(workspace, "/") {
				return errors.New("--workspace must be an absolute POSIX path")
			}

			created := len(args) == 0
			if !created {
				for _, flag := range createOnlyFlags {
					if cmd.Flags().Changed(flag) {
						return fmt.Errorf("--%s only applies when creating a new Box; omit BOX_ID", flag)
					}
				}
			}

			c, err := a.client()
			if err != nil {
				return err
			}

			ctx := cmd.Context()
			diag := cmd.ErrOrStderr()
			var box gen.SandboxResponse

			if created {
				mem := memoryMB
				if memorySpec != "" {
					mem, err = parseSizeMiB(memorySpec)
					if err != nil {
						return fmt.Errorf("--memory: %w", err)
					}
				}
				dsk := diskMB
				if diskSpec != "" {
					dsk, err = parseSizeMiB(diskSpec)
					if err != nil {
						return fmt.Errorf("--disk: %w", err)
					}
				}
				if cores < 1 || mem < 1 || dsk < 1 {
					return errors.New("cores, memory, and disk must be positive")
				}
				var acc *gen.AcceleratorRequest
				if accelerator != "" {
					acc, err = parseAcceleratorSpec(accelerator)
					if err != nil {
						return err
					}
					if acc.Class != nil && *acc.Class == gen.Mps {
						return errors.New("jupyter requires Linux; --accelerator class=mps requires macOS")
					}
				}
				cidrs := allowCIDRs
				if len(cidrs) == 0 {
					cidrs = []string{"0.0.0.0/0"}
				}
				gw := gen.Gateway
				rt := gen.SandboxVm
				req := gen.CreateSandboxRequest{
					Name: &name,
					Spec: &gen.SandboxSpecRequest{
						Runtime:     &rt,
						Network:     &gw,
						Life:        &life,
						Accelerator: acc,
						DiskMb:      &dsk,
						Cpu: &gen.CpuRequest{
							Vcpus:    &cores,
							MemoryMb: &mem,
						},
						Ingress: &gen.SandboxIngress{
							Ports:      []int{port},
							AllowCidrs: cidrs,
						},
					},
				}
				var opts []rsibox.KeyedOption
				if idempotencyKey != "" {
					opts = append(opts, rsibox.WithIdempotencyKey(idempotencyKey))
				}
				if !asJSON {
					_, _ = fmt.Fprintln(diag, "Creating Box for Jupyter...")
				}
				box, err = c.CreateSandbox(ctx, req, opts...)
				if err != nil {
					return err
				}
				if box.State != "running" {
					box, err = c.WaitUntilRunning(ctx, box.Id)
					if err != nil {
						return err
					}
				}
			} else {
				box, err = c.GetSandbox(ctx, args[0])
				if err != nil {
					return err
				}
				if slices.Contains([]string{"requested", "queued", "scheduled", "creating", "starting"}, box.State) {
					box, err = c.WaitUntilRunning(ctx, box.Id)
					if err != nil {
						return err
					}
				}
			}

			if err := validateJupyterBox(box); err != nil {
				return err
			}
			tunnel, box, err := resolveJupyterTunnel(ctx, c, box, port)
			if err != nil {
				return err
			}

			installMode := "auto"
			if noInstall {
				installMode = "no-install"
			}
			ready, err := bootstrapJupyter(ctx, c, box.Id, port, workspace, installMode, asJSON, diag)
			if err != nil {
				return fmt.Errorf("jupyter setup for %s: %w", box.Id, err)
			}

			baseURL, wsURL := jupyterEndpointURLs(tunnel)
			result := jupyterOutput{
				BoxID:      box.Id,
				URL:        baseURL,
				WSURL:      wsURL,
				Token:      ready.Token,
				TunnelHost: tunnel.Host,
				Port:       port,
				Region:     derefStr(box.Region),
				Workspace:  workspace,
				Created:    created,
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), result)
			}

			browserURL := baseURL + "/?token=" + ready.Token
			if ready.Reused {
				_, _ = fmt.Fprintln(diag, "Jupyter ready (reused existing server)")
			} else {
				_, _ = fmt.Fprintln(diag, "Jupyter ready")
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), browserURL); err != nil {
				return err
			}
			if !noBrowser {
				if err := openBrowser(ctx, browserURL); err != nil {
					_, _ = fmt.Fprintf(diag, "Could not open browser: %v\n", err)
				}
			}
			return nil
		},
	}

	fs := cmd.Flags()
	fs.StringVar(&name, "name", "jupyter", "Name for a new Box")
	fs.StringVar(&accelerator, "accelerator", "", "GPU spec for a new Box: MODEL[:COUNT] or class=cuda|rocm|xpu[:COUNT]")
	fs.IntVar(&cores, "cores", 2, "Number of vCPUs for a new Box")
	fs.StringVar(&memorySpec, "memory", "", "Memory capacity for a new Box (e.g. 4GiB, 8GiB)")
	fs.Int64Var(&memoryMB, "memory-mb", 4096, "Memory capacity in MiB for a new Box")
	fs.StringVar(&diskSpec, "disk", "", "Disk capacity for a new Box (e.g. 50GiB, 100GB)")
	fs.Int64Var(&diskMB, "disk-mb", 51200, "Disk capacity in MiB for a new Box")
	fs.StringVar(&life, "life", "24h", "Lifetime for a new Box from first running state")
	fs.StringArrayVar(&allowCIDRs, "allow-cidr", nil, "IPv4 CIDR allowed to reach the Jupyter ingress port (repeatable)")
	fs.StringVar(&idempotencyKey, "idempotency-key", "", "Idempotency-Key for safe Box creation retries")
	fs.IntVar(&port, "port", defaultJupyterPort, "Guest loopback TCP port for jupyter-server")
	fs.StringVar(&workspace, "workspace", defaultJupyterWorkspace, "Jupyter root directory inside the Box")
	fs.BoolVar(&noInstall, "no-install", false, "Fail instead of installing jupyter-server and ipykernel")
	fs.BoolVar(&noBrowser, "no-browser", false, "Print the Jupyter URL without opening a browser")
	fs.BoolVar(&asJSON, "json", false, "Output structured Jupyter connection metadata as JSON")
	return cmd
}

func validateJupyterBox(box gen.SandboxResponse) error {
	if box.State != "running" {
		return fmt.Errorf("box is %s; jupyter requires a running Box", box.State)
	}
	if box.Spec.Runtime != "" && box.Spec.Runtime != gen.SandboxVm {
		return errors.New("jupyter requires a Linux sandbox-vm Box")
	}
	if box.Network != gen.Gateway {
		return errors.New("jupyter requires gateway networking for TLS ingress")
	}
	return nil
}

func findJupyterTunnel(box gen.SandboxResponse, port int) (gen.SandboxTunnel, bool, error) {
	if box.Tunnels == nil {
		return gen.SandboxTunnel{}, false, nil
	}
	for _, t := range *box.Tunnels {
		if t.Port != port {
			continue
		}
		if !tunnelHostRe.MatchString(strings.ToLower(t.Host)) {
			return gen.SandboxTunnel{}, false, fmt.Errorf("invalid tunnel host %q for port %d", t.Host, port)
		}
		return t, true, nil
	}
	return gen.SandboxTunnel{}, false, nil
}

func resolveJupyterTunnel(ctx context.Context, c *rsibox.Client, box gen.SandboxResponse, port int) (gen.SandboxTunnel, gen.SandboxResponse, error) {
	if tunnel, ok, err := findJupyterTunnel(box, port); ok || err != nil {
		return tunnel, box, err
	}
	if box.Spec.Ingress == nil || !slices.Contains(box.Spec.Ingress.Ports, port) {
		return gen.SandboxTunnel{}, box, fmt.Errorf("box %s does not expose ingress port %d; create a Box with --ingress-port %d", box.Id, port, port)
	}
	deadline := time.Now().Add(jupyterTunnelWaitMax)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return gen.SandboxTunnel{}, box, ctx.Err()
		case <-time.After(jupyterTunnelPollDelay):
		}
		refreshed, err := c.GetSandbox(ctx, box.Id)
		if err != nil {
			return gen.SandboxTunnel{}, box, err
		}
		box = refreshed
		if box.State != "running" {
			return gen.SandboxTunnel{}, box, fmt.Errorf("box is %s; jupyter requires a running Box", box.State)
		}
		if tunnel, ok, err := findJupyterTunnel(box, port); ok || err != nil {
			return tunnel, box, err
		}
	}
	return gen.SandboxTunnel{}, box, fmt.Errorf("box %s configures ingress port %d, but its tunnel hostname is not ready yet; retry shortly", box.Id, port)
}

func jupyterEndpointURLs(t gen.SandboxTunnel) (string, string) {
	authority := t.Host
	if t.TlsPort != 0 && t.TlsPort != 443 {
		authority = net.JoinHostPort(t.Host, strconv.Itoa(t.TlsPort))
	}
	return "https://" + authority, "wss://" + authority
}

func bootstrapJupyter(
	ctx context.Context,
	c *rsibox.Client,
	boxID string,
	port int,
	workspace, installMode string,
	asJSON bool,
	diag interface{ Write([]byte) (int, error) },
) (jupyterReadyPayload, error) {
	if !asJSON {
		_, _ = fmt.Fprintln(diag, "Preparing Jupyter...")
	}
	env := map[string]string{"HOME": "/root", "NO_COLOR": "1"}
	req := gen.ExecSandboxRequest{
		Cmd:      []string{"sh", "-c", jupyterRemoteScript, "rsibox-jupyter", strconv.Itoa(port), workspace, installMode},
		Cwd:      rsibox.Ptr("/"),
		User:     rsibox.Ptr("root"),
		TimeoutS: rsibox.Ptr(jupyterBootstrapTimeout),
		Env:      &env,
	}
	var stderrBuf bytes.Buffer
	var runOpts []rsibox.RunOption
	if asJSON {
		runOpts = append(runOpts, rsibox.WithStderr(&stderrBuf))
	} else {
		runOpts = append(runOpts, rsibox.WithStderr(diag))
	}
	res, err := c.RunCommand(ctx, boxID, req, runOpts...)
	if err != nil {
		return jupyterReadyPayload{}, err
	}
	if res.ExitCode != nil && *res.ExitCode != 0 {
		detail := strings.TrimSpace(stderrBuf.String())
		if detail != "" {
			return jupyterReadyPayload{}, fmt.Errorf("jupyter bootstrap exited with code %d: %s", *res.ExitCode, detail)
		}
		return jupyterReadyPayload{}, fmt.Errorf("jupyter bootstrap exited with code %d", *res.ExitCode)
	}
	return parseJupyterReadyOutput(res.Stdout)
}

func parseJupyterReadyOutput(raw string) (jupyterReadyPayload, error) {
	var found bool
	var payload jupyterReadyPayload
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		body, ok := strings.CutPrefix(line, jupyterReadyPrefix)
		if !ok {
			continue
		}
		var parsed jupyterReadyPayload
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			return jupyterReadyPayload{}, fmt.Errorf("invalid jupyter readiness response: %w", err)
		}
		if !jupyterTokenRe.MatchString(parsed.Token) {
			return jupyterReadyPayload{}, errors.New("invalid jupyter authentication token in readiness response")
		}
		payload = parsed
		found = true
	}
	if !found {
		return jupyterReadyPayload{}, errors.New("jupyter server did not report readiness")
	}
	return payload, nil
}
