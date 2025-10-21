# ORCAT - Orca Attack Toolkit

ORCAT is a modular attack toolkit written in Go, designed for security professionals and enthusiasts to perform various network attacks and stress tests. It provides a flexible framework for executing different types of attacks through easily extendable modules.

## Features

- Modular architecture for easy addition of new attack types.
- Support for multiple attack vectors.
- Configurable parameters for fine-tuning attacks.
- Concurrent execution for efficient performance.

## Installation

1. Ensure you have Go installed on your system.
2. Clone the repository:
   ```bash
   git clone https://github.com/qxbao/orcat.git
   ```
3. Navigate to the project directory:
   ```bash
   cd orcat
   ```
4. Build the project:

   ```bash
   go build
   ```

5. Run the project with custom flags:
   ```bash
   ./orcat # Add your flags here
   ```

## Usage

To use ORCAT, run the compiled binary with the desired module and parameters. For example:

```bash
./orcat --host=example.com --port=443 --tls=true --nthread=1000
```

## Status

| Service           | Status  |
| ----------------- | ------- |
| HTTP Flood        | planned |
| TCP SYN Flood     | planned |
| DNS Amplification | planned |
| Slowloris Attack  | active  |
| UDP Flood         | planned |
| Layer 7 DDoS      | planned |

## Contributing
Contributions are welcome! Please fork the repository and submit a pull request with your changes. Make sure to follow the existing code style and include tests for new features.