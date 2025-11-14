# Simple Makefile for cecrypto library
# For production builds, consider using CMake instead

CC = gcc
AR = ar
CFLAGS = -Wall -Wextra -pedantic -std=c11 -O2 -fPIC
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

# Default target
all: directories $(LIB_DIR)/$(STATIC_LIB) $(LIB_DIR)/$(SHARED_LIB)

# Create necessary directories
directories:
	@mkdir -p $(BUILD_DIR) $(LIB_DIR)

# Compile object files
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Build static library
$(LIB_DIR)/$(STATIC_LIB): $(OBJECTS)
	$(AR) rcs $@ $^
	@echo "Built static library: $@"

# Build shared library
$(LIB_DIR)/$(SHARED_LIB): $(OBJECTS)
	$(CC) -shared -o $@ $^
	@echo "Built shared library: $@"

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

.PHONY: all directories install uninstall clean
