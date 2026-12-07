CLUSTER ?= chaperone
KUBE_CONTEXT := kind-$(CLUSTER)

.PHONY: build test vet kind-up kind-down run

build:
	go build -o bin/chaperone ./cmd/chaperone

test:
	go test ./...

vet:
	go vet ./...

# Create a local cluster with the scoped demo identity installed.
kind-up:
	kind create cluster --name $(CLUSTER)
	kubectl --context $(KUBE_CONTEXT) apply -f hack/demo-rbac.yaml

kind-down:
	kind delete cluster --name $(CLUSTER)

# Run the proxy against the demo cluster. In another shell:
#   KUBECONFIG=agent.kubeconfig kubectl get pods -A
run: build
	bin/chaperone proxy --context $(KUBE_CONTEXT) --as chaperone-agent \
		--audit-log audit.jsonl --write-kubeconfig agent.kubeconfig
