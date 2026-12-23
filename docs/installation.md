# Installation

## Build 4 offline release bundle

For the complete Build 4 ZIP, use the [deployment guide](deployment.md) and
the bundled installer. The validated offline targets are Linux x86-64 and
CPython 3.12/3.13. The source installation guidance below is retained for
developers and is not a claim of cross-platform validation.

## Prerequisites

- Python 3.11 or later
- Git
- pip
- Python virtual environment support

## Clone the Repository

```bash
git clone https://github.com/0xploitNinja/ADSentinel.git
cd ADSentinel
```

The repository URL will become available after public release.

## Linux and macOS

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install ADSentinel:

```bash
python -m pip install --upgrade pip
pip install -e .
```

## Windows PowerShell

Create and activate a virtual environment:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Install ADSentinel:

```powershell
python -m pip install --upgrade pip
python -m pip install -e .
```

## Verify Installation

```bash
adsentinel info
adsentinel version
adsentinel --help
```

## Development Installation

Install development and testing dependencies:

```bash
pip install -e ".[dev]"
```

Run automated validation:

```bash
ruff check adsentinel/ tests/
pytest -q
```

## Build a Distribution Package

```bash
pip install build
python -m build
```

Distribution packages are generated in the dist/ directory.

## Troubleshooting

### Command Not Found

Ensure the virtual environment is activated and ADSentinel
has been installed successfully.

Alternatively, invoke the CLI directly:

```bash
python -m adsentinel --help
```

### Python Version Compatibility

Verify the installed Python version:

```bash
python --version
```

Python 3.11 or later is required.

## Platform Compatibility

Development and automated testing have been performed
on Parrot OS using Python 3.13. Build 1 validation is also performed
on a Linux environment with Python 3.12.

Windows, macOS, and other supported Python versions
require additional compatibility validation.

## Author

0xploitNinja
