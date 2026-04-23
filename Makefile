
# Install GoVPP definitions from VPP JSON API. The script looks into the default
# VPP api directory for source files.
install-govpp-defs:
	@./scripts/install-go-api.sh
	@echo "GoVPP definitions installed"

# Build the qp-vpp binary
build-binary:
	@echo Building $@
	go build -o bin/qp-vpp ./cmd/qp-vpp

# Build qp-vpp image
build-demo-image: build-binary
	@echo Building $@
	docker build -t vpp:wireguard .

# Run the demo
demo: cleanup
	@echo "Starting qp-vpp PoC demo"
	@sudo ./scripts/demo.sh

# Clean the demo
cleanup:
	@echo "Cleaning up qp-vpp PoC demo"
	@sudo ./scripts/demo-cleanup.sh

# Run qp-vpp unit tests
test:
	@echo "Starting qp-vpp unit tests"
	@go test -v ./internal/*