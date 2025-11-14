# CECrypto

A C library for cryptographic operations.

## Building

### Using CMake (Recommended)

```bash
mkdir build
cd build
cmake ..
make
```

### Using Make

```bash
make
```

## Installation

### CMake

```bash
cd build
sudo make install
```

### Make

```bash
sudo make install
```

## Usage

Include the library in your project:

```c
#include <cecrypto/cecrypto.h>

int main(void) {
    cecrypto_init();
    
    // Use library functions here
    
    cecrypto_cleanup();
    return 0;
}
```

Compile your program:

```bash
# Using pkg-config
gcc myprogram.c $(pkg-config --cflags --libs cecrypto) -o myprogram

# Or manually
gcc myprogram.c -I/usr/local/include -L/usr/local/lib -lcecrypto -o myprogram
```

## Running Tests

```bash
cd build
make test
```

## Running Examples

```bash
cd build
./examples/example_basic
```

## Documentation

See [docs/API.md](docs/API.md) for detailed API documentation.

## License

KYBER - MIT Licence - https://github.com/GiacomoPope/kyber-py - (Converted from python)

## Contributing

[Add contribution guidelines here]
