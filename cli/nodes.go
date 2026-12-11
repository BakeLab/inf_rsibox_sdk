package main

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	rsibox "github.com/BakeLab/inf_rsibox_sdk/go"
	"github.com/BakeLab/inf_rsibox_sdk/go/gen"
	"github.com/spf13/cobra"
)

var nodeNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func enrollCommand(a *app) *cobra.Command {
	var (
		org     string
		reissue bool
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "enroll <NODE_NAME>",
		Short: "Mint a one-time enrollment ticket for a Linux GPU node",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if !nodeNameRe.MatchString(name) {
				return errors.New("node name must be 1-63 lowercase letters, digits, '.', '_', or '-', starting with a letter or digit")
			}
			c, err := a.client()
			if err != nil {
				return err
			}
			req := gen.CreateNodeEnrollTicketRequest{Name: name}
			if org != "" {
				req.Org = &org
			}
			effProject := a.project
			if effProject == "" {
				effProject = c.Project()
			}
			if effProject != "" {
				req.Project = &effProject
			}
			if reissue {
				req.Reissue = &reissue
			}

			res, err := c.CreateNodeEnrollTicket(cmd.Context(), req)
			if err != nil {
				return err
			}
			if asJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			snippet, err := enrollmentBootstrap(res.Endpoint, res.EnrollTicket)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if _, err := fmt.Fprintf(out, "node_id: %s\nname: %s\norganization: %s\nproject: %s\nendpoint: %s\nexpires_at: %s\n",
				res.NodeId, res.Name, res.Organization, res.Project, res.Endpoint,
				time.UnixMilli(res.ExpiresAtMs).UTC().Format(time.RFC3339),
			); err != nil {
				return err
			}
			_, err = fmt.Fprintf(out, "\nRun in a root shell on your Linux GPU host (sudo -i):\n%s\n", snippet)
			return err
		},
	}
	fs := cmd.Flags()
	fs.StringVar(&org, "org", "", "Organization slug (defaults to your active team)")
	fs.BoolVar(&reissue, "reissue", false, "Issue a fresh one-time ticket for an existing node")
	fs.BoolVar(&asJSON, "json", false, "Output enrollment ticket response as JSON")
	return cmd
}

// enrollmentBootstrap follows BB's ticket bootstrap protocol; the ticket is
// passed through stdin to curl and the updater, never their process arguments.
func enrollmentBootstrap(endpoint, ticket string) (string, error) {
	if !regexp.MustCompile(`^bbe_[A-Za-z0-9._-]+$`).MatchString(ticket) || len(ticket) > 256 {
		return "", errors.New("enrollment returned an invalid one-time ticket")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(endpoint, "\r\n") {
		return "", errors.New("enrollment returned an invalid control endpoint")
	}
	endpoint = strings.TrimRight(endpoint, "/")
	tls := "--proto '=https' --tlsv1.3 "
	if u.Scheme == "http" {
		tls = ""
	}
	return fmt.Sprintf(`(
  set +ax
  set -eu
  umask 077
  tmp=$(mktemp -d) || exit 1
  trap 'rm -rf "$tmp"' EXIT INT TERM
  unset ticket
  ticket=%s
  case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; *) echo "unsupported architecture" >&2; exit 1 ;; esac
  bin="$tmp/bb-node-update"
  printf 'header = "Authorization: Bearer %%s"\n' "$ticket" | curl -q %s-fsSL --config - -o "$bin" %s"$arch"
  chmod 0700 "$bin"
  printf '%%s\n' "$ticket" | "$bin" bootstrap --control-url %s --enroll-ticket-stdin
)`, shellQuote(ticket), tls, shellQuote(endpoint+"/v1/nodes/assets/bootstrap/bb-node-update-linux-"), shellQuote(endpoint)), nil
}

func nodesCommand(a *app) *cobra.Command {
	root := &cobra.Command{
		Use:   "nodes",
		Short: "Inspect and manage enrolled organization GPU nodes",
	}

	var (
		listOrg  string
		listJSON bool
	)
	listCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List enrolled nodes in your organization",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			res, err := c.ListEnrolledNodes(cmd.Context(), &rsibox.ListEnrolledNodesOptions{
				Org:     listOrg,
				Project: a.project,
			})
			if err != nil {
				return err
			}
			if listJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			if len(res.Items) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "No nodes enrolled")
				return err
			}
			rows := make([][]string, 0, len(res.Items))
			for _, n := range res.Items {
				status := "offline"
				if n.Online {
					status = "online"
					if n.Draining != nil && *n.Draining {
						status = "draining"
					}
				}
				gpus := "-"
				if len(n.Gpus) > 0 {
					parts := make([]string, 0, len(n.Gpus))
					for _, g := range n.Gpus {
						parts = append(parts, fmt.Sprintf("%sx%d", g.Model, g.Count))
					}
					gpus = strings.Join(parts, ",")
				}
				projects := "-"
				if len(n.Projects) > 0 {
					projects = strings.Join(n.Projects, ",")
				}
				rows = append(rows, []string{
					n.Name,
					n.NodeId,
					status,
					strconv.Itoa(n.Vcpus),
					formatMiB(n.MemoryMb),
					gpus,
					projects,
				})
			}
			return writeTable(cmd.OutOrStdout(), []string{"NAME", "ID", "STATUS", "CPUS", "MEMORY", "GPUS", "PROJECTS"}, rows)
		},
	}
	listCmd.Flags().StringVar(&listOrg, "org", "", "Filter by organization slug")
	listCmd.Flags().BoolVar(&listJSON, "json", false, "Output enrolled nodes as JSON")

	var (
		unenrollOrg  string
		unenrollJSON bool
	)
	unenrollCmd := &cobra.Command{
		Use:     "unenroll <NODE>",
		Aliases: []string{"remove"},
		Short:   "Unenroll an idle node from your organization",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			res, err := c.UnenrollNode(cmd.Context(), args[0], unenrollOrg)
			if err != nil {
				return err
			}
			if unenrollJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Unenrolled node %s (%s)\n", res.Name, res.Status)
			return err
		},
	}
	unenrollCmd.Flags().StringVar(&unenrollOrg, "org", "", "Organization slug")
	unenrollCmd.Flags().BoolVar(&unenrollJSON, "json", false, "Output response as JSON")

	var (
		projOrg  string
		projJSON bool
	)
	projectsCmd := &cobra.Command{
		Use:   "projects <NODE> <PROJECT...>",
		Short: "Set project bindings for an enrolled node",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			res, err := c.SetNodeProjects(cmd.Context(), args[0], args[1:], projOrg)
			if err != nil {
				return err
			}
			if projJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", res.NodeId, strings.Join(res.Projects, ","))
			return err
		},
	}
	projectsCmd.Flags().StringVar(&projOrg, "org", "", "Organization slug")
	projectsCmd.Flags().BoolVar(&projJSON, "json", false, "Output response as JSON")

	root.AddCommand(listCmd, unenrollCmd, projectsCmd)
	return root
}
