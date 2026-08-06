# Simple Makefile for cecrypto library
# For production builds, consider using CMake instead

CC = gcc
AR = ar
DEBUG ?= 0
ifeq ($(DEBUG),1)
CFLAGS = -Wall -Wextra -pedantic -std=c11 -g -O0 -fno-omit-frame-pointer -fPIC
else
CFLAGS = -Wall -Wextra -pedantic -std=c11 -O2 -fPIC
endif
INCLUDES = -Iinclude
PREFIX ?= /usr/local

# Library name
LIB_NAME = cecrypto
STATIC_LIB = lib$(LIB_NAME).a
SHARED_LIB = lib$(LIB_NAME).so

# Directories
SRC_DIR = src
BUILD_DIR = build
LIB_DIR = lib

# Source files
SOURCES = $(wildcard $(SRC_DIR)/*.c)
OBJECTS = $(SOURCES:$(SRC_DIR)/%.c=$(BUILD_DIR)/%.o)

# Test sources and binaries
TEST_SRCS = $(wildcard tests/test_*.c)
TEST_BINS = $(patsubst tests/%.c,$(BUILD_DIR)/tests/%,$(TEST_SRCS))
TEST_TARGETS = $(patsubst tests/test_%.c,test_%,$(TEST_SRCS))

# Default target
all: directories $(LIB_DIR)/$(STATIC_LIB) $(LIB_DIR)/$(SHARED_LIB)

# Create necessary directories
directories:
	@mkdir -p $(BUILD_DIR) $(LIB_DIR)

# Ensure build directories exist
$(BUILD_DIR):
	@mkdir -p $@

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Build test executables
$(BUILD_DIR)/tests/%: tests/%.c $(LIB_DIR)/$(STATIC_LIB)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $< $(LIB_DIR)/$(STATIC_LIB)

$(LIB_DIR):
	@mkdir -p $@

# Build static library
$(LIB_DIR)/$(STATIC_LIB): $(OBJECTS) | $(LIB_DIR)
	$(AR) rcs $@ $^
	@echo "Built static library: $@"

# Build shared library
$(LIB_DIR)/$(SHARED_LIB): $(OBJECTS) | $(LIB_DIR)
	$(CC) -shared -o $@ $^
	@echo "Built shared library: $@"

# Run all tests
test: $(TEST_BINS)
	@for test_bin in $(TEST_BINS); do \
		echo "Running $$test_bin"; \
		$$test_bin || exit 1; \
	done

tests: test

# Run an individual test
test_%: $(BUILD_DIR)/tests/test_%
	@echo "Running $<"
	@./$<

# Install libraries and headers
install: all
	install -d $(PREFIX)/lib
	install -d $(PREFIX)/include/$(LIB_NAME)
	install -m 644 $(LIB_DIR)/$(STATIC_LIB) $(PREFIX)/lib/
	install -m 755 $(LIB_DIR)/$(SHARED_LIB) $(PREFIX)/lib/
	install -m 644 include/$(LIB_NAME)/*.h $(PREFIX)/include/$(LIB_NAME)/
	@echo "Installed to $(PREFIX)"

# Uninstall
uninstall:
	rm -f $(PREFIX)/lib/$(STATIC_LIB)
	rm -f $(PREFIX)/lib/$(SHARED_LIB)
	rm -rf $(PREFIX)/include/$(LIB_NAME)
	@echo "Uninstalled from $(PREFIX)"

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR) $(LIB_DIR)
	@echo "Cleaned build artifacts"

.PHONY: all directories install uninstall clean test $(TEST_TARGETS)
