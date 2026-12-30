# Builds the native library. Override CFLAGS_ARCH if -march=native is not wanted (e.g. building on one machine, running on another).
CC ?= gcc
CFLAGS_ARCH ?= -march=native
CFLAGS ?= -O3 $(CFLAGS_ARCH) -fopenmp -fPIC -Wall -Wextra -Wno-unused-parameter
all: build/libbgpse.so
build/libbgpse.so: csrc/ascon_tile.c csrc/v2core.c csrc/chaos.c csrc/ascon_scalar.h
	mkdir -p build
	$(CC) $(CFLAGS) -shared -o $@ csrc/ascon_tile.c csrc/v2core.c csrc/chaos.c -lm
clean:
	rm -rf build
