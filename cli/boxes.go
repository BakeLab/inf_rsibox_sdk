package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	rsibox "github.com/BakeLab/inf_rsibox_sdk/go"
	"github.com/BakeLab/inf_rsibox_sdk/go/gen"
	"github.com/spf13/cobra"
)

func parseAcceleratorSpec(raw string) (*gen.AcceleratorRequest, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	count := 1
	target := s
	if idx := strings.LastIndex(s, ":"); idx != -1 {
		n, err := strconv.Atoi(s[idx+1:])
		if err != nil || n < 1 {
			return nil, fmt.Errorf("invalid accelerator count in %q", raw)
		}
		count = n
		target = s[:idx]
	}
	if strings.HasPrefix(strings.ToLower(target), "class=") {
		cls := gen.AcceleratorClass(strings.ToLower(strings.TrimPrefix(target, target[:6])))
		switch cls {
		case gen.Cuda, gen.Rocm, gen.Xpu, gen.Mps:
			return &gen.AcceleratorRequest{Class: &cls, Count: &count}, nil
		default:
			return nil, fmt.Errorf("unsupported accelerator class %q (expected cuda, rocm, xpu, or mps)", cls)
		}
	}
	if target == "" {
		return nil, fmt.Errorf("invalid accelerator %q", raw)
	}
	return &gen.AcceleratorRequest{Model: &target, Count: &count}, nil
}

func boxCommand(a *app) *cobra.Command {
	root := &cobra.Command{
		Use:     "box",
		Aliases: []string{"sandbox", "boxes"},
		Short:   "Create and manage RSIBox sandboxes",
	}
	root.AddCommand(
		boxCreateCmd(a),
		boxListCmd(a),
		boxGetCmd(a),
		boxGPUCmd(a),
		boxEventsCmd(a),
		boxExecCmd(a),
		boxLogsCmd(a),
		boxUploadCmd(a),
		boxDownloadCmd(a),
		boxNetworkCmd(a),
		boxPackageSetCmd(a),
		boxStopCmd(a),
	)
	return root
}

func boxCreateCmd(a *app) *cobra.Command {
	var (
		name            string
		accelerator     string
		cores           int
		memorySpec      string
		memoryMB        int64
		memoryLimitMB   int64
		diskSpec        string
		diskMB          int64
		life            string
		network         string
		allowHosts      []string
		ingressPorts    []int
		ingressCIDRs    []string
		hardwareProfile string
		idempotencyKey  string
		noWait          bool
		asJSON          bool
	)
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new sandbox and wait until it is running",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec := &gen.SandboxSpecRequest{}

			if accelerator != "" {
				acc, err := parseAcceleratorSpec(accelerator)
				if err != nil {
					return err
				}
				spec.Accelerator = acc
			}

			var cpu gen.CpuRequest
			hasCPU := false
			if cmd.Flags().Changed("cores") {
				if cores < 1 {
					return errors.New("--cores must be positive")
				}
				cpu.Vcpus = &cores
				hasCPU = true
			}
			if memorySpec != "" {
				m, err := parseSizeMiB(memorySpec)
				if err != nil {
					return fmt.Errorf("--memory: %w", err)
				}
				cpu.MemoryMb = &m
				hasCPU = true
			} else if cmd.Flags().Changed("memory-mb") {
				if memoryMB < 1 {
					return errors.New("--memory-mb must be positive")
				}
				cpu.MemoryMb = &memoryMB
				hasCPU = true
			}
			if cmd.Flags().Changed("memory-limit-mb") {
				if memoryLimitMB < 1 {
					return errors.New("--memory-limit-mb must be positive")
				}
				cpu.MemoryLimitMb = &memoryLimitMB
				hasCPU = true
			}
			if hasCPU {
				spec.Cpu = &cpu
			}

			if diskSpec != "" {
				d, err := parseSizeMiB(diskSpec)
				if err != nil {
					return fmt.Errorf("--disk: %w", err)
				}
				spec.DiskMb = &d
			} else if cmd.Flags().Changed("disk-mb") {
				if diskMB < 1 {
					return errors.New("--disk-mb must be positive")
				}
				spec.DiskMb = &diskMB
			}

			if life != "" {
				spec.Life = &life
			}

			if len(ingressPorts) > 0 {
				for _, p := range ingressPorts {
					if p < 1 || p > 65535 {
						return fmt.Errorf("invalid --ingress-port %d", p)
					}
				}
				cidrs := ingressCIDRs
				if len(cidrs) == 0 {
					cidrs = []string{"0.0.0.0/0"}
				}
				spec.Ingress = &gen.SandboxIngress{
					Ports:      ingressPorts,
					AllowCidrs: cidrs,
				}
			}

			if network == "" && (len(allowHosts) > 0 || len(ingressPorts) > 0) {
				network = string(gen.Gateway)
			}
			if network != "" {
				mode := gen.SandboxNetworkMode(network)
				if mode != gen.Gateway && mode != gen.None {
					return fmt.Errorf("invalid --network %q (expected gateway or none)", network)
				}
				spec.Network = &mode
			}
			if len(allowHosts) > 0 {
				spec.AllowedHosts = &allowHosts
			}
			if hardwareProfile != "" {
				spec.Hardware = &gen.HardwareRequest{Profile: &hardwareProfile}
			}

			req := gen.CreateSandboxRequest{Spec: spec}
			if name != "" {
				req.Name = &name
			}

			c, err := a.client()
			if err != nil {
				return err
			}
			var opts []rsibox.KeyedOption
			if idempotencyKey != "" {
				opts = append(opts, rsibox.WithIdempotencyKey(idempotencyKey))
			}
			box, err := c.CreateSandbox(cmd.Context(), req, opts...)
			if err != nil {
				return err
			}
			if !noWait && box.State != "running" {
				box, err = c.WaitUntilRunning(cmd.Context(), box.Id)
				if err != nil {
					return err
				}
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), box)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", box.Id, box.State, dash(box.Name))
			return err
		},
	}
	fs := cmd.Flags()
	fs.StringVar(&name, "name", "", "Sandbox name")
	fs.StringVar(&accelerator, "accelerator", "", "GPU spec: MODEL[:COUNT] or class=cuda|rocm|xpu|mps[:COUNT]")
	fs.IntVar(&cores, "cores", 0, "Number of vCPUs")
	fs.StringVar(&memorySpec, "memory", "", "Memory capacity (e.g. 8GiB, 4096MiB)")
	fs.Int64Var(&memoryMB, "memory-mb", 0, "Memory capacity in MiB")
	fs.Int64Var(&memoryLimitMB, "memory-limit-mb", 0, "Memory cgroup ceiling in MiB")
	fs.StringVar(&diskSpec, "disk", "", "Disk capacity (e.g. 50GiB, 100GB)")
	fs.Int64Var(&diskMB, "disk-mb", 0, "Disk capacity in MiB")
	fs.StringVar(&life, "life", "", "Sandbox lifetime from first running state (e.g. 30m, 2h, 24h)")
	fs.StringVar(&network, "network", "", "Network mode: gateway or none")
	fs.StringArrayVar(&allowHosts, "allow-host", nil, "Allowed egress hostname pattern (repeatable)")
	fs.IntSliceVar(&ingressPorts, "ingress-port", nil, "Guest loopback TCP port exposed via TLS tunnel (repeatable)")
	fs.StringArrayVar(&ingressCIDRs, "ingress-allow-cidr", nil, "IPv4 CIDR allowed to access ingress ports (repeatable)")
	fs.StringVar(&hardwareProfile, "hardware-profile", "", "Exact hardware profile hash from /v1/hardware")
	fs.StringVar(&idempotencyKey, "idempotency-key", "", "Idempotency-Key for safe retries")
	fs.BoolVar(&noWait, "no-wait", false, "Return immediately after create without waiting for running state")
	fs.BoolVar(&asJSON, "json", false, "Output sandbox record as JSON")
	return cmd
}

func boxListCmd(a *app) *cobra.Command {
	var (
		states []string
		limit  int
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List sandboxes in the current project",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			res, err := c.ListSandboxes(cmd.Context(), &rsibox.ListSandboxesOptions{
				Limit:  limit,
				States: states,
			})
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			rows := make([][]string, 0, len(res.Items))
			for _, b := range res.Items {
				acc := "-"
				if b.Spec.Accelerator != nil {
					cnt := 1
					if b.Spec.Accelerator.Count != nil {
						cnt = *b.Spec.Accelerator.Count
					}
					label := derefStr(b.Spec.Accelerator.Model)
					if label == "" && b.Spec.Accelerator.Class != nil {
						label = "class=" + string(*b.Spec.Accelerator.Class)
					}
					if label != "" {
						acc = fmt.Sprintf("%s:%d", label, cnt)
					}
				}
				rows = append(rows, []string{
					b.Id,
					dash(b.Name),
					b.State,
					string(b.Network),
					dash(derefStr(b.Region)),
					acc,
				})
			}
			return writeTable(cmd.OutOrStdout(), []string{"ID", "NAME", "STATE", "NETWORK", "REGION", "ACCELERATOR"}, rows)
		},
	}
	cmd.Flags().StringArrayVar(&states, "state", nil, "Filter by lifecycle state (repeatable)")
	cmd.Flags().IntVar(&limit, "limit", 0, "Maximum number of sandboxes to return")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output sandboxes as JSON")
	return cmd
}

func boxGetCmd(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "get <BOX>",
		Short: "Fetch full sandbox record as JSON",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			box, err := c.GetSandbox(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), box)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", true, "Output sandbox record as JSON")
	return cmd
}

func boxGPUCmd(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "gpu <BOX>",
		Short: "Show live GPU telemetry for a sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			status, err := c.GetSandboxGPUStatus(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), status)
			}
			if len(status.Devices) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "No GPU telemetry available")
				return err
			}
			rows := make([][]string, 0, len(status.Devices))
			for i, d := range status.Devices {
				util := "-"
				if d.UtilizationRatio != nil {
					util = fmt.Sprintf("%.0f%%", *d.UtilizationRatio*100)
				}
				mem := "-"
				if d.MemoryUsedBytes != nil && d.MemoryTotalBytes != nil {
					mem = fmt.Sprintf("%d/%d MiB", *d.MemoryUsedBytes/(1024*1024), *d.MemoryTotalBytes/(1024*1024))
				}
				rows = append(rows, []string{strconv.Itoa(i), d.Model, util, mem})
			}
			return writeTable(cmd.OutOrStdout(), []string{"INDEX", "MODEL", "UTIL", "MEMORY"}, rows)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output GPU telemetry as JSON")
	return cmd
}

func boxEventsCmd(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "events <BOX>",
		Short: "Show lifecycle events for a sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			events, err := c.GetSandboxEvents(cmd.Context(), args[0], 0, 0)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), events)
			}
			rows := make([][]string, 0, len(events.Items))
			for _, ev := range events.Items {
				ts := time.UnixMilli(ev.TsMs).UTC().Format(time.RFC3339)
				rows = append(rows, []string{
					strconv.FormatInt(ev.Seq, 10),
					ts,
					ev.State,
					dash(derefStr(ev.ReasonCode)),
					dash(derefStr(ev.Reason)),
				})
			}
			return writeTable(cmd.OutOrStdout(), []string{"SEQ", "TIME", "STATE", "CODE", "REASON"}, rows)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output lifecycle events as JSON")
	return cmd
}

func boxExecCmd(a *app) *cobra.Command {
	var (
		detach         bool
		cwd            string
		timeoutS       int
		envPairs       []string
		user           string
		idempotencyKey string
		asJSON         bool
	)
	cmd := &cobra.Command{
		Use:   "exec [flags] <BOX> -- <CMD...>",
		Short: "Execute a command inside a running sandbox",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			boxID := args[0]
			command := args[1:]
			req := gen.ExecSandboxRequest{Cmd: command}
			if cwd != "" {
				req.Cwd = &cwd
			}
			if cmd.Flags().Changed("timeout") {
				if timeoutS < 1 {
					return errors.New("--timeout must be positive")
				}
				req.TimeoutS = &timeoutS
			}
			if user != "" {
				req.User = &user
			}
			if len(envPairs) > 0 {
				envMap := make(map[string]string, len(envPairs))
				for _, pair := range envPairs {
					k, v, ok := strings.Cut(pair, "=")
					if !ok || k == "" {
						return fmt.Errorf("invalid --env %q (expected KEY=VALUE)", pair)
					}
					envMap[k] = v
				}
				req.Env = &envMap
			}

			c, err := a.client()
			if err != nil {
				return err
			}
			if detach {
				var opts []rsibox.KeyedOption
				if idempotencyKey != "" {
					opts = append(opts, rsibox.WithIdempotencyKey(idempotencyKey))
				}
				created, err := c.ExecSandbox(cmd.Context(), boxID, req, opts...)
				if err != nil {
					return err
				}
				if asJSON {
					return writeJSON(cmd.OutOrStdout(), created)
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), created.ExecId)
				return err
			}

			var runOpts []rsibox.RunOption
			if idempotencyKey != "" {
				runOpts = append(runOpts, rsibox.WithRunIdempotencyKey(idempotencyKey))
			}
			if !asJSON {
				runOpts = append(runOpts, rsibox.WithStdout(cmd.OutOrStdout()), rsibox.WithStderr(cmd.ErrOrStderr()))
			}
			res, err := c.RunCommand(cmd.Context(), boxID, req, runOpts...)
			if err != nil {
				return err
			}
			if asJSON {
				out := struct {
					ExecID    string `json:"exec_id"`
					RunID     string `json:"run_id"`
					State     string `json:"state"`
					ExitCode  *int   `json:"exit_code"`
					OOMKilled *bool  `json:"oom_killed"`
					Stdout    string `json:"stdout"`
					Stderr    string `json:"stderr"`
				}{
					ExecID:    res.ExecID,
					RunID:     res.RunID,
					State:     res.State,
					ExitCode:  res.ExitCode,
					OOMKilled: res.OOMKilled,
					Stdout:    res.Stdout,
					Stderr:    res.Stderr,
				}
				if err := writeJSON(cmd.OutOrStdout(), out); err != nil {
					return err
				}
			}
			if res.ExitCode != nil && *res.ExitCode != 0 {
				return &exitError{code: *res.ExitCode}
			}
			if res.State != "succeeded" && res.ExitCode == nil {
				return &exitError{code: 1}
			}
			return nil
		},
	}
	fs := cmd.Flags()
	fs.BoolVarP(&detach, "detach", "d", false, "Start execution and print exec ID without waiting")
	fs.StringVar(&cwd, "cwd", "", "Working directory inside the sandbox")
	fs.IntVar(&timeoutS, "timeout", 0, "Command timeout in seconds")
	fs.StringArrayVar(&envPairs, "env", nil, "Environment variable KEY=VALUE (repeatable)")
	fs.StringVar(&user, "user", "", "Guest OS username")
	fs.StringVar(&idempotencyKey, "idempotency-key", "", "Idempotency-Key for safe retries")
	fs.BoolVar(&asJSON, "json", false, "Output execution result as JSON")
	return cmd
}

func boxLogsCmd(a *app) *cobra.Command {
	var (
		follow bool
		asJSON bool
	)
	cmd := &cobra.Command{
		Use:   "logs [flags] <EXEC_ID>",
		Short: "Fetch or follow stdout/stderr logs of an execution",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			execID := args[0]
			var stdoutSince, stderrSince int64
			var stdoutBuf, stderrBuf bytes.Buffer
			var last gen.ExecOutputResponse
			for {
				waitS := 0.0
				if follow {
					waitS = 25.0
				}
				page, err := c.GetExecOutput(cmd.Context(), execID, stdoutSince, stderrSince, waitS)
				if err != nil {
					return err
				}
				last = page
				for _, seg := range page.Stdout.Segments {
					if asJSON {
						stdoutBuf.WriteString(seg.Data)
					} else if _, err := io.WriteString(cmd.OutOrStdout(), seg.Data); err != nil {
						return err
					}
				}
				for _, seg := range page.Stderr.Segments {
					if asJSON {
						stderrBuf.WriteString(seg.Data)
					} else if _, err := io.WriteString(cmd.ErrOrStderr(), seg.Data); err != nil {
						return err
					}
				}
				advanced := page.Stdout.NextSince > stdoutSince || page.Stderr.NextSince > stderrSince
				stdoutSince = page.Stdout.NextSince
				stderrSince = page.Stderr.NextSince

				if page.OutputComplete || (!follow && !advanced) {
					break
				}
			}
			if asJSON {
				out := struct {
					Exec           gen.ExecResponse `json:"exec"`
					OutputComplete bool             `json:"output_complete"`
					Stdout         string           `json:"stdout"`
					Stderr         string           `json:"stderr"`
				}{
					Exec:           last.Exec,
					OutputComplete: last.OutputComplete,
					Stdout:         stdoutBuf.String(),
					Stderr:         stderrBuf.String(),
				}
				return writeJSON(cmd.OutOrStdout(), out)
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Stream logs until the execution finishes")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output logs and execution metadata as JSON")
	return cmd
}

func boxUploadCmd(a *app) *cobra.Command {
	var (
		modeStr string
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "upload [flags] <BOX> <LOCAL> <REMOTE>",
		Short: "Upload a local file to a sandbox with SHA-256 verification",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			boxID, localPath, remotePath := args[0], args[1], args[2]
			f, err := os.Open(localPath)
			if err != nil {
				return err
			}
			defer func() { _ = f.Close() }()
			info, err := f.Stat()
			if err != nil {
				return err
			}
			if info.IsDir() {
				return fmt.Errorf("%s is a directory; upload expects a regular file", localPath)
			}
			opts := []rsibox.UploadOption{
				rsibox.WithFileSize(info.Size()),
				rsibox.WithFilename(filepath.Base(localPath)),
			}
			if modeStr != "" {
				parsed, err := strconv.ParseInt(modeStr, 8, 32)
				if err != nil || parsed < 0 || parsed > 0o777 {
					return fmt.Errorf("invalid --mode %q (expected octal permissions like 0644 or 755)", modeStr)
				}
				opts = append(opts, rsibox.WithFileMode(int(parsed)))
			}
			c, err := a.client()
			if err != nil {
				return err
			}
			receipt, err := c.UploadFile(cmd.Context(), boxID, remotePath, f, opts...)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), receipt)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Uploaded %d bytes (sha256=%s) -> %s\n", receipt.Size, receipt.Sha256, remotePath)
			return err
		},
	}
	cmd.Flags().StringVar(&modeStr, "mode", "", "POSIX octal file mode (e.g. 0644, 0755)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output upload receipt as JSON")
	return cmd
}

func boxDownloadCmd(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "download <BOX> <REMOTE> <LOCAL>",
		Short: "Download a file from a sandbox with SHA-256 receipt verification",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			boxID, remotePath, localPath := args[0], args[1], args[2]
			dir := filepath.Dir(localPath)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			tmp, err := os.CreateTemp(dir, ".rsibox-download-*")
			if err != nil {
				return err
			}
			tmpPath := tmp.Name()
			cleanup := true
			defer func() {
				if cleanup {
					_ = os.Remove(tmpPath)
				}
			}()

			c, err := a.client()
			if err != nil {
				_ = tmp.Close()
				return err
			}
			receipt, err := c.DownloadFile(cmd.Context(), boxID, remotePath, tmp)
			if err != nil {
				_ = tmp.Close()
				return err
			}
			if err := tmp.Close(); err != nil {
				return err
			}
			if err := os.Rename(tmpPath, localPath); err != nil {
				return err
			}
			cleanup = false
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), receipt)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Downloaded %d bytes (sha256=%s) -> %s\n", receipt.Size, receipt.Sha256, localPath)
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output download receipt as JSON")
	return cmd
}

func boxNetworkCmd(a *app) *cobra.Command {
	var (
		network    string
		allowHosts []string
		wait       bool
		asJSON     bool
	)
	cmd := &cobra.Command{
		Use:   "network <BOX>",
		Short: "Update live egress network policy for a running sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := gen.SandboxNetworkMode(network)
			if mode != gen.Gateway && mode != gen.None {
				return errors.New("--network must be gateway or none")
			}
			req := gen.SandboxNetworkRequest{Network: mode}
			if mode == gen.Gateway && cmd.Flags().Changed("allow-host") {
				req.AllowedHosts = &allowHosts
			} else if mode == gen.None {
				empty := []string{}
				req.AllowedHosts = &empty
			}
			waitS := 0.0
			if wait {
				waitS = 25.0
			}
			c, err := a.client()
			if err != nil {
				return err
			}
			res, err := c.SetSandboxNetwork(cmd.Context(), args[0], req, waitS)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			hosts := "all"
			if res.Network == gen.None {
				hosts = "none"
			} else if len(res.AllowedHosts) > 0 {
				hosts = strings.Join(res.AllowedHosts, ", ")
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", res.SandboxId, res.Network, hosts)
			return err
		},
	}
	cmd.Flags().StringVar(&network, "network", "", "Target network mode: gateway or none (required)")
	_ = cmd.MarkFlagRequired("network")
	cmd.Flags().StringArrayVar(&allowHosts, "allow-host", nil, "Allowed egress hostname pattern (repeatable)")
	cmd.Flags().BoolVar(&wait, "wait", false, "Wait up to 25s for the guest firewall to confirm the policy")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output network policy response as JSON")
	return cmd
}

func boxPackageSetCmd(a *app) *cobra.Command {
	var timeoutS int
	cmd := &cobra.Command{
		Use:       "package-set <BOX> <accelerator|docker>",
		Short:     "Install a base package set inside a running sandbox-vm",
		Args:      cobra.ExactArgs(2),
		ValidArgs: []string{"accelerator", "docker"},
		RunE: func(cmd *cobra.Command, args []string) error {
			boxID, preset := args[0], args[1]
			if preset != "accelerator" && preset != "docker" {
				return fmt.Errorf("unsupported package set %q (expected accelerator or docker)", preset)
			}
			c, err := a.client()
			if err != nil {
				return err
			}
			res, err := c.PackageSet(
				cmd.Context(),
				boxID,
				preset,
				rsibox.WithPackageSetTimeout(timeoutS),
				rsibox.WithPackageSetStdout(cmd.OutOrStdout()),
				rsibox.WithPackageSetStderr(cmd.ErrOrStderr()),
			)
			if err != nil {
				return err
			}
			if res.ExitCode != nil && *res.ExitCode != 0 {
				return &exitError{code: *res.ExitCode}
			}
			return nil
		},
	}
	cmd.Flags().IntVar(&timeoutS, "timeout", 1800, "Install timeout in seconds")
	return cmd
}

func boxStopCmd(a *app) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "stop <BOX>",
		Short: "Stop a sandbox",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			res, err := c.StopSandbox(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", res.SandboxId, res.State)
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output stop response as JSON")
	return cmd
}
