
# Install GoVPP definitions from VPP JSON API. The script looks into the default
# VPP api directory for source files.
install-govpp-defs:
	@./scripts/install-go-api.sh
	@echo "GoVPP definitions installed"

# Build the qp-vpp binary
build-qp-vpp:
	@echo Building $@
	go build -o bin/qp-vpp ./cmd/qp-vpp

# Build qp-vpp image
build-qp-vpp-image: build-qp-vpp
	@echo Building $@
	docker build -t vpp:wireguard .

# Run the demo
run-demo:
	@echo "Starting qp-vpp PoC demo"
	@sudo ./scripts/demo.sh
