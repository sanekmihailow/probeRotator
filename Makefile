# get the latest commit branch, hash, and date
TAG=$(shell git describe --tags --abbrev=0 --exact-match 2>/dev/null)
BRANCH=$(if $(TAG),$(TAG),$(shell git rev-parse --abbrev-ref HEAD 2>/dev/null))
HASH=$(shell git rev-parse --short=7 HEAD 2>/dev/null)
TIMESTAMP=$(shell git log -1 --format=%ct HEAD 2>/dev/null | xargs -I{} date -u -d @{} +%Y%m%dT%H%M%S)
GIT_REV=$(shell printf "%s-%s-%s" "$(BRANCH)" "$(HASH)" "$(TIMESTAMP)")
REV=$(if $(filter --,$(GIT_REV)),latest,$(GIT_REV)) # fallback to latest if not in git repo

all: test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-X main.revision=$(REV) -s -w" -o .bin/proberotator ./cmd/proberotator

test:
	go clean -testcache
	go test -race -coverprofile=coverage.out ./...
	grep -v "_mock.go" coverage.out | grep -v mocks > coverage_no_mocks.out
	go tool cover -func=coverage_no_mocks.out
	rm coverage.out coverage_no_mocks.out

lint:
	golangci-lint run

generate:
	go generate ./...

fmt:
	gofmt -s -w $(shell find . -type f -name "*.go" -not -path "./vendor/*")
	goimports -local github.com/sanekmihailow/proberotator -w $(shell find . -type f -name "*.go" -not -path "./vendor/*")

docker:
	docker build --build-arg REVISION=$(REV) -t proberotator:$(REV) .

# the agent pod in k3s pulling from a daemon on this host, slow: builds the image
e2e-k8s:
	docker build --build-arg REVISION=e2e -t proberotator:e2e .
	PROBEROTATOR_TEST_IMAGE=proberotator:e2e go test -count=1 -timeout 15m -run TestAgentPod_InK3s -v ./cmd/proberotator

version:
	@echo "branch: $(BRANCH), hash: $(HASH), timestamp: $(TIMESTAMP)"
	@echo "revision: $(REV)"

.PHONY: all build test lint generate fmt docker e2e-k8s version
