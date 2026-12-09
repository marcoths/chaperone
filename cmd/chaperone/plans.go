package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/marcoths/chaperone/internal/control"
	"github.com/marcoths/chaperone/internal/plan"
)

func planCmds(socket *string) []*cobra.Command {
	client := func() *control.Client { return control.NewClient(*socket) }

	list := &cobra.Command{
		Use:   "plans",
		Short: "List held requests and their state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			plans, err := client().List()
			if err != nil {
				return err
			}
			if len(plans) == 0 {
				fmt.Println("No plans.")
				return nil
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
			fmt.Fprintln(tw, "ID\tSTATE\tAGE\tAGENT\tSUMMARY")
			for _, p := range plans {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", p.ID, p.State, age(p.CreatedAt), p.Agent, p.Summary)
			}
			return tw.Flush()
		},
	}

	show := &cobra.Command{
		Use:   "show ID",
		Short: "Show a plan and the change it would make",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := client().Get(args[0])
			if err != nil {
				return err
			}
			printPlan(p)
			return nil
		},
	}

	approve := &cobra.Command{
		Use:   "approve ID...",
		Short: "Approve held requests; the agent's next retry goes through",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return each(args, func(id string) error {
				p, err := client().Approve(id, operator())
				if err != nil {
					return err
				}
				fmt.Printf("approved %s: %s (valid for %s)\n", p.ID, p.Summary, time.Until(p.ExpiresAt).Round(time.Second))
				return nil
			})
		},
	}

	var reason string
	deny := &cobra.Command{
		Use:   "deny ID...",
		Short: "Deny held requests; retries are refused with the reason",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return each(args, func(id string) error {
				p, err := client().Deny(id, operator(), reason)
				if err != nil {
					return err
				}
				fmt.Printf("denied %s: %s\n", p.ID, p.Summary)
				return nil
			})
		},
	}
	deny.Flags().StringVar(&reason, "reason", "", "explanation passed back to the agent")

	return []*cobra.Command{list, show, approve, deny}
}

// each runs fn for every ID, so one bad ID does not stop the rest.
func each(ids []string, fn func(string) error) error {
	var errs []error
	for _, id := range ids {
		if err := fn(id); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errors.Join(errs...)
}

func printPlan(p plan.Plan) {
	fmt.Printf("Plan:     %s\n", p.ID)
	fmt.Printf("State:    %s\n", p.State)
	fmt.Printf("Summary:  %s\n", p.Summary)
	fmt.Printf("Agent:    %s (acting as %s)\n", p.Agent, p.User)
	fmt.Printf("Request:  %s %s", p.Method, p.Path)
	if p.Query != "" {
		fmt.Printf("?%s", p.Query)
	}
	fmt.Println()
	fmt.Printf("Created:  %s ago\n", age(p.CreatedAt))
	if p.State == plan.Pending || p.State == plan.Approved {
		fmt.Printf("Expires:  in %s\n", time.Until(p.ExpiresAt).Round(time.Second))
	}
	if p.DecidedBy != "" {
		fmt.Printf("Decided:  %s by %s\n", p.Decision, p.DecidedBy)
	}
	if p.Reason != "" {
		fmt.Printf("Reason:   %s\n", p.Reason)
	}
	if p.AppliedStatus != 0 {
		fmt.Printf("Applied:  upstream answered %d\n", p.AppliedStatus)
	}
	if p.Diff != "" {
		fmt.Printf("\n%s", p.Diff)
		if !strings.HasSuffix(p.Diff, "\n") {
			fmt.Println()
		}
	}
}

func age(t time.Time) string {
	return time.Since(t).Round(time.Second).String()
}

func operator() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "unknown"
}
