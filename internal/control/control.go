// Package control is the operator's channel to a running proxy: listing
// plans and deciding them. It is served on a Unix socket, never on the port
// the agent uses, so that reaching the proxy does not mean being able to
// approve your own requests.
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/marcoths/chaperone/internal/plan"
)

// DefaultSocket is ~/.chaperone/control.sock.
func DefaultSocket() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "chaperone.sock"
	}
	return filepath.Join(home, ".chaperone", "control.sock")
}

// Listen opens the control socket, readable only by the current user.
func Listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
		conn.Close()
		return nil, fmt.Errorf("another chaperone is already serving %s", path)
	}
	// Nothing answered, so any file there is left over from a dead process.
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

type decision struct {
	By     string `json:"by"`
	Reason string `json:"reason,omitempty"`
}

// NewHandler serves the control API for a plan store.
func NewHandler(store *plan.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /plans", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, store.List())
	})
	mux.HandleFunc("GET /plans/{id}", func(w http.ResponseWriter, r *http.Request) {
		p, err := store.Get(r.PathValue("id"))
		respond(w, p, err)
	})
	mux.HandleFunc("POST /plans/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		var d decision
		_ = json.NewDecoder(r.Body).Decode(&d)
		p, err := store.Approve(r.PathValue("id"), d.By)
		respond(w, p, err)
	})
	mux.HandleFunc("POST /plans/{id}/deny", func(w http.ResponseWriter, r *http.Request) {
		var d decision
		_ = json.NewDecoder(r.Body).Decode(&d)
		p, err := store.Deny(r.PathValue("id"), d.By, d.Reason)
		respond(w, p, err)
	})
	return mux
}

func respond(w http.ResponseWriter, p plan.Plan, err error) {
	switch {
	case errors.Is(err, plan.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusOK, p)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Client talks to a running proxy over its control socket.
type Client struct {
	socket string
	http   *http.Client
}

func NewClient(socket string) *Client {
	return &Client{
		socket: socket,
		http: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", socket)
				},
			},
		},
	}
}

func (c *Client) List() ([]plan.Plan, error) {
	var out []plan.Plan
	return out, c.do(http.MethodGet, "/plans", nil, &out)
}

func (c *Client) Get(id string) (plan.Plan, error) {
	var out plan.Plan
	return out, c.do(http.MethodGet, "/plans/"+id, nil, &out)
}

func (c *Client) Approve(id, by string) (plan.Plan, error) {
	var out plan.Plan
	return out, c.do(http.MethodPost, "/plans/"+id+"/approve", decision{By: by}, &out)
}

func (c *Client) Deny(id, by, reason string) (plan.Plan, error) {
	var out plan.Plan
	return out, c.do(http.MethodPost, "/plans/"+id+"/deny", decision{By: by, Reason: reason}, &out)
}

func (c *Client) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	// The host is ignored: the transport always dials the socket.
	req, err := http.NewRequest(method, "http://chaperone"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("reaching chaperone at %s (is the proxy running?): %w", c.socket, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return errors.New(e.Error)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
