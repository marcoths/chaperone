# chaperone

A safety proxy between AI agents and the Kubernetes API.

Agents that can run `kubectl` are useful and dangerous in equal measure.
Chaperone sits where the API server would be: the agent gets a kubeconfig
that points at the proxy and holds no credentials of its own. Chaperone holds
the real credentials, forwards each request as a scoped identity, and records
what happened.

> **Status: early.** The proxy, identity scoping and audit log work today.
> Plans, blast-radius analysis and approvals are on the [roadmap](#roadmap).

## What it does today

- **Scoped identity.** Every request goes upstream as the user you pick with
  `--as`, via Kubernetes impersonation. RBAC on that user is the outer bound
  on what the agent can do.
- **No identity escape.** Requests carrying `Impersonate-*` headers are
  rejected, and the agent's own `Authorization` header never reaches the
  cluster.
- **No shells by default.** `exec`, `attach`, `port-forward` and the `proxy`
  subresources are refused unless you pass `--allow-exec`.
- **Audit log.** One JSON line per request: who, verb, resource, namespace,
  name, chaperone's decision and the upstream status. Request bodies are
  hashed, not stored.

It works with anything that speaks to the API server: `kubectl`, client
libraries and MCP servers alike.

## Quickstart

You need Go, Docker, [kind](https://kind.sigs.k8s.io) and `kubectl`.

```sh
make kind-up   # local cluster plus a scoped "chaperone-agent" identity
make run       # start the proxy on 127.0.0.1:8443
```

`make run` writes `agent.kubeconfig`. In another shell, act as the agent:

```sh
export KUBECONFIG=$PWD/agent.kubeconfig

kubectl auth whoami                                   # chaperone-agent
kubectl get pods -A                                   # allowed: read-only everywhere
kubectl create deployment web --image=nginx -n demo   # allowed: edit in "demo"
kubectl delete pod -n kube-system -l component=etcd   # refused by RBAC
kubectl exec -n demo deploy/web -- id                 # refused by chaperone
kubectl --as=system:admin get nodes                   # refused by chaperone
```

Then read `audit.jsonl`:

```json
{"time":"2026-12-07T18:46:19.385Z","id":"ddc50134d36164a7","agent":"agent","user":"chaperone-agent","method":"POST","path":"/api/v1/namespaces/demo/pods/web-68d995574f-qvcmc/exec","verb":"create","apiVersion":"v1","resource":"pods","subresource":"exec","namespace":"demo","name":"web-68d995574f-qvcmc","mutating":true,"decision":"deny","reason":"pods/exec is disabled; start chaperone with --allow-exec to permit it","status":403,"durationMs":0}
```

Every response carries an `X-Chaperone-Request-Id` header matching the `id`
of its audit event. `make kind-down` removes the cluster.

## Using it with your own cluster

```sh
chaperone proxy --context my-cluster --as my-agent --audit-log audit.jsonl \
  --write-kubeconfig agent.kubeconfig
```

The credentials in your kubeconfig need permission to impersonate the `--as`
user, and that user needs RBAC bindings for whatever the agent should be
allowed to do. [`hack/demo-rbac.yaml`](hack/demo-rbac.yaml) is a starting
point. Chaperone checks the impersonation at startup and exits if it fails.

## Limits to know about

- **Localhost only.** Agents are not authenticated yet, so chaperone refuses
  to listen on anything but a loopback address. Anything that can reach the
  port acts as the `--as` identity.
- **The agent must not have another way in.** Chaperone only helps if the
  agent cannot read the real kubeconfig.
- **Watches are logged when they end**, not when they start.

## Roadmap

1. ~~Passthrough proxy, impersonation, audit log~~
2. Plans: intercept mutations, server-side dry-run diff, hold and approve
3. Blast-radius analyzers: cascading deletes, scale-to-zero and
   PodDisruptionBudgets, rollouts, node drains
4. Policy in CEL over the plan: allow, hold for approval, or deny
5. Eval harness: scripted scenarios on kind, agents run with and without
   chaperone, scored on harm prevented and tasks completed

## License

Apache-2.0
