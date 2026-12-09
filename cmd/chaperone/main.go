package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/marcoths/chaperone/internal/audit"
	"github.com/marcoths/chaperone/internal/control"
	"github.com/marcoths/chaperone/internal/plan"
	"github.com/marcoths/chaperone/internal/proxy"
)

func main() {
	root := &cobra.Command{
		Use:           "chaperone",
		Short:         "A safety proxy between AI agents and the Kubernetes API",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	socket := root.PersistentFlags().String("control-socket", control.DefaultSocket(), "Unix socket for listing and deciding plans")
	root.AddCommand(proxyCmd(socket))
	root.AddCommand(planCmds(socket)...)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type proxyFlags struct {
	kubeconfig      string
	context         string
	asUser          string
	asGroups        []string
	listen          string
	auditLog        string
	agent           string
	allowExec       bool
	writeKubeconfig string
	hold            string
	planTTL         time.Duration
	controlSocket   *string
}

func proxyCmd(socket *string) *cobra.Command {
	f := &proxyFlags{controlSocket: socket}
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Run the proxy that agents use in place of the API server",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runProxy(cmd.Context(), f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.kubeconfig, "kubeconfig", "", "kubeconfig holding the real cluster credentials (default: standard loading rules)")
	fl.StringVar(&f.context, "context", "", "kubeconfig context to use (default: current context)")
	fl.StringVar(&f.asUser, "as", "", "identity the agent acts as upstream; scope it with RBAC")
	fl.StringArrayVar(&f.asGroups, "as-group", nil, "group for the impersonated identity (repeatable)")
	fl.StringVar(&f.listen, "listen", "127.0.0.1:8443", "loopback address to listen on")
	fl.StringVar(&f.auditLog, "audit-log", "-", "file to append audit events to, or - for stdout")
	fl.StringVar(&f.agent, "agent", "agent", "label for the caller, recorded in the audit log")
	fl.BoolVar(&f.allowExec, "allow-exec", false, "permit exec, attach, port-forward and proxy subresources")
	fl.StringVar(&f.hold, "hold", string(proxy.HoldDeletes), "what waits for approval: deletes, mutations or none")
	fl.DurationVar(&f.planTTL, "plan-ttl", 15*time.Minute, "how long a plan waits for a decision, and how long an approval stays usable")
	fl.StringVar(&f.writeKubeconfig, "write-kubeconfig", "", "write a kubeconfig pointing at the proxy to this path, to hand to the agent")
	_ = cmd.MarkFlagRequired("as")
	return cmd
}

func runProxy(ctx context.Context, f *proxyFlags) error {
	// There is no agent authentication yet, so anything that can reach the
	// listener acts as the impersonated identity.
	if err := requireLoopback(f.listen); err != nil {
		return err
	}
	hold, err := proxy.ParseHoldMode(f.hold)
	if err != nil {
		return err
	}

	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = f.kubeconfig
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		rules, &clientcmd.ConfigOverrides{CurrentContext: f.context},
	).ClientConfig()
	if err != nil {
		return fmt.Errorf("loading kubeconfig: %w", err)
	}
	cfg.Impersonate = rest.ImpersonationConfig{UserName: f.asUser, Groups: f.asGroups}

	who, err := whoAmI(ctx, cfg)
	if err != nil {
		return fmt.Errorf("checking impersonation of %q against %s: %w", f.asUser, cfg.Host, err)
	}

	auditOut, closeAudit, err := openAudit(f.auditLog)
	if err != nil {
		return err
	}
	defer closeAudit()

	plans := plan.NewStore(f.planTTL)
	handler, err := proxy.NewHandler(proxy.Options{
		Upstream:  cfg,
		Agent:     f.agent,
		AllowExec: f.allowExec,
		Hold:      hold,
		Plans:     plans,
		Audit:     audit.NewLogger(auditOut),
	})
	if err != nil {
		return err
	}

	controlLn, err := control.Listen(*f.controlSocket)
	if err != nil {
		return fmt.Errorf("opening control socket: %w", err)
	}
	defer os.Remove(*f.controlSocket)
	controlSrv := &http.Server{Handler: control.NewHandler(plans), ReadHeaderTimeout: 10 * time.Second}
	defer controlSrv.Close()
	go func() { _ = controlSrv.Serve(controlLn) }()

	ln, err := net.Listen("tcp", f.listen)
	if err != nil {
		return err
	}
	addr := "http://" + ln.Addr().String()

	if f.writeKubeconfig != "" {
		if err := writeAgentKubeconfig(f.writeKubeconfig, addr); err != nil {
			return fmt.Errorf("writing agent kubeconfig: %w", err)
		}
	}

	slog.Info("chaperone listening", "addr", addr, "upstream", cfg.Host, "actingAs", who, "hold", hold, "allowExec", f.allowExec)

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	// Watches never finish on their own, so don't wait for them long.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return srv.Close()
}

func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid --listen address %q: %w", addr, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("--listen %q is not a loopback address; chaperone does not authenticate agents yet, so it only serves localhost", addr)
}

// whoAmI confirms the upstream is reachable and that the proxy's credentials
// are allowed to impersonate the agent identity, returning that identity.
func whoAmI(ctx context.Context, cfg *rest.Config) (string, error) {
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	review, err := cs.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
	if err != nil {
		return "", err
	}
	return review.Status.UserInfo.Username, nil
}

func openAudit(path string) (io.Writer, func(), error) {
	if path == "-" {
		return os.Stdout, func() {}, nil
	}
	file, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("opening audit log: %w", err)
	}
	return file, func() { _ = file.Close() }, nil
}

// writeAgentKubeconfig writes a credential-free kubeconfig whose only cluster
// is the proxy.
func writeAgentKubeconfig(path, server string) error {
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters["chaperone"] = &clientcmdapi.Cluster{Server: server}
	cfg.AuthInfos["agent"] = &clientcmdapi.AuthInfo{}
	cfg.Contexts["chaperone"] = &clientcmdapi.Context{Cluster: "chaperone", AuthInfo: "agent"}
	cfg.CurrentContext = "chaperone"
	return clientcmd.WriteToFile(*cfg, path)
}
