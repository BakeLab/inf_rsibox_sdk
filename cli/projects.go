package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/BakeLab/inf_rsibox_sdk/go/gen"
	"github.com/spf13/cobra"
)

func projectCommand(a *app) *cobra.Command {
	root := &cobra.Command{
		Use:     "project",
		Aliases: []string{"projects"},
		Short:   "List projects, select default project, and inspect GPU offers",
	}

	var listJSON bool
	listCmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List projects accessible to your credential",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			res, err := c.ListProjects(cmd.Context())
			if err != nil {
				return err
			}
			if listJSON {
				return writeJSON(cmd.OutOrStdout(), res)
			}
			rows := make([][]string, 0, len(res.Items))
			for _, p := range res.Items {
				rows = append(rows, []string{p.Slug, p.Name, p.Id})
			}
			return writeTable(cmd.OutOrStdout(), []string{"SLUG", "NAME", "ID"}, rows)
		},
	}
	listCmd.Flags().BoolVar(&listJSON, "json", false, "Output projects as JSON")

	useCmd := &cobra.Command{
		Use:   "use <SLUG>",
		Short: "Save the default project slug for sandbox commands",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			slug := strings.TrimSpace(args[0])
			if !projectSlugRe.MatchString(slug) {
				return errors.New("invalid project slug; see rsibox project list")
			}
			origin, err := resolveOrigin()
			if err != nil {
				return err
			}
			c, err := a.client()
			if err != nil {
				return err
			}
			projects, err := c.ListProjects(cmd.Context())
			if err != nil {
				return err
			}
			accessible := false
			for _, p := range projects.Items {
				if p.Slug == slug {
					accessible = true
					break
				}
			}
			if !accessible {
				return fmt.Errorf("project %q is unavailable to this credential; see rsibox project list", slug)
			}
			scope, err := currentProjectScope(origin)
			if err != nil {
				return err
			}
			path, err := stateFilePath("project", scope)
			if err != nil {
				return err
			}
			if err := writePrivateJSON(path, slug); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Using project %s\n", slug)
			return err
		},
	}

	var offersJSON bool
	offersCmd := &cobra.Command{
		Use:   "offers [SLUG]",
		Short: "Show offered GPU classes, models, and resource limits for a project",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			slug := ""
			if len(args) == 1 {
				slug = strings.TrimSpace(args[0])
			} else if a.project != "" {
				slug = a.project
			} else if envProj := strings.TrimSpace(os.Getenv("RSIBOX_PROJECT")); envProj != "" {
				slug = envProj
			} else if c.Project() != "" {
				slug = c.Project()
			}
			if slug == "" {
				projects, err := c.ListProjects(cmd.Context())
				if err != nil {
					return err
				}
				if len(projects.Items) == 0 {
					return errors.New("no projects accessible to this credential")
				}
				slug = projects.Items[0].Slug
				for _, p := range projects.Items {
					if p.Slug == "default" {
						slug = p.Slug
						break
					}
				}
			}
			if !projectSlugRe.MatchString(slug) {
				return fmt.Errorf("invalid project slug %q", slug)
			}
			offers, err := c.GetProjectOffers(cmd.Context(), slug)
			if err != nil {
				return err
			}
			if offersJSON {
				return writeJSON(cmd.OutOrStdout(), offers)
			}
			return printProjectOffers(cmd.OutOrStdout(), offers)
		},
	}
	offersCmd.Flags().BoolVar(&offersJSON, "json", false, "Output offers and limits as JSON")

	root.AddCommand(listCmd, useCmd, offersCmd)
	return root
}

func printProjectOffers(w io.Writer, offers gen.ProjectOffersResponse) error {
	if _, err := fmt.Fprintf(w, "Project: %s\n", offers.Project); err != nil {
		return err
	}
	if len(offers.Gpus.Offered) == 0 {
		if _, err := fmt.Fprintln(w, "Offered GPUs: none"); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "Offered GPUs: %s\n", strings.Join(offers.Gpus.Offered, ", ")); err != nil {
			return err
		}
		if len(offers.Gpus.Models) > 0 {
			if _, err := fmt.Fprintf(w, "  Models: %s\n", strings.Join(offers.Gpus.Models, ", ")); err != nil {
				return err
			}
		}
		if len(offers.Gpus.Classes) > 0 {
			if _, err := fmt.Fprintf(w, "  Classes: %s\n", strings.Join(offers.Gpus.Classes, ", ")); err != nil {
				return err
			}
		}
	}
	if len(offers.Gpus.PerGpuLimits) > 0 {
		if _, err := fmt.Fprintln(w, "Per-GPU resource limits:"); err != nil {
			return err
		}
		for _, r := range offers.Gpus.PerGpuLimits {
			if _, err := fmt.Fprintf(w, "  %d vCPUs, %s memory, %s disk\n", r.Vcpus, formatMiB(r.MemoryMb), formatMiB(r.DiskMb)); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintf(w, "Limits:\n  Max sandboxes: %d\n  Max GPUs: %s\n  Max vCPUs: %s\n  Max memory: %s\n  Max lifetime: %s\n",
		offers.Limits.MaxSandboxes,
		formatOptInt64(offers.Limits.MaxAccelerators),
		formatOptInt64(offers.Limits.MaxVcpus),
		formatOptMiB(offers.Limits.MaxMemoryMb),
		formatOptSeconds(offers.Limits.MaxLifeSeconds),
	)
	return err
}

func formatMiB(mib int64) string {
	if mib >= 1024 && mib%1024 == 0 {
		return fmt.Sprintf("%d GiB", mib/1024)
	}
	return fmt.Sprintf("%d MiB", mib)
}

func formatOptInt64(v *int64) string {
	if v == nil {
		return "unlimited"
	}
	return fmt.Sprintf("%d", *v)
}

func formatOptMiB(v *int64) string {
	if v == nil {
		return "unlimited"
	}
	return formatMiB(*v)
}

func formatOptSeconds(v *int64) string {
	if v == nil {
		return "unlimited"
	}
	s := *v
	switch {
	case s >= 86400 && s%86400 == 0:
		return fmt.Sprintf("%dd", s/86400)
	case s >= 3600 && s%3600 == 0:
		return fmt.Sprintf("%dh", s/3600)
	case s >= 60 && s%60 == 0:
		return fmt.Sprintf("%dm", s/60)
	default:
		return fmt.Sprintf("%ds", s)
	}
}
