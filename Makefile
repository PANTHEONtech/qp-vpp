
# Install GoVPP definitions from VPP JSON API. The script looks into the default
# VPP api directory for source files.
install-govpp-defs:
	@./scripts/install-go-api.sh
	@echo "GoVPP definitions installed"

QRYPT_SDK_DIR := qrypt-sdk
QRYPT_SDK_TARBALL := $(QRYPT_SDK_DIR)/QryptSecurity-c-linux-x86_64.tar.gz
QRYPT_SDK_HEADER := $(QRYPT_SDK_DIR)/linux-x86_64/c/include/QryptSecurityC/qryptsecurity_c.h

# Extract the Qrypt SDK tarball on demand so cgo can find the headers and libs
$(QRYPT_SDK_HEADER): $(QRYPT_SDK_TARBALL)
	@echo "Extracting Qrypt SDK"
	@tar -xzf $(QRYPT_SDK_TARBALL) -C $(QRYPT_SDK_DIR)

# Build the qp-vpp binary
build-binary: $(QRYPT_SDK_HEADER)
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