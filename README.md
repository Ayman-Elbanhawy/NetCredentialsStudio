# Net Credentials Studio

Net Credentials Studio is a Windows-focused desktop interface for authorized packet capture review and PCAP analysis. It packages a Python 3 / Qt workflow around credential-marker discovery, live capture monitoring, filtering, charting, and export features.

Repository: <https://github.com/Ayman-Elbanhawy/NetCredentialsStudio>

## Ownership

Maintained for this public repository by Ayman Elbanhawy / Softwaremile.com.

## Features

- Live capture using Scapy and Npcap-compatible interfaces
- Offline `.pcap` and `.pcapng` analysis
- Credential event table with optional secret masking
- Protocol and keyword filtering
- Real-time protocol and timeline charts
- CSV, JSON, and encrypted export options
- Local HTML help and GitHub repository links available from the application

## Project Layout

- `netcredentials_studio/` - Qt desktop application package
- `net-creds.py` - reference legacy script retained in the repository
- `docs/help/index.html` - professional HTML help set for the current desktop app
- `exports/` - default export destination
- `NetCredentialsStudioData/` - local writable settings folder
- `StartMe.bat` - Windows launcher that provisions the virtual environment and starts the GUI

## Quick Start

1. Install Python 3.11+ on Windows.
2. Install Npcap if you want to perform live capture.
3. Run `StartMe.bat`.

The launcher creates `.venv`, installs dependencies from `requirements-studio.txt`, compiles the package, and opens the application.

## Running Manually

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip setuptools wheel
.venv\Scripts\python -m pip install -r requirements-studio.txt
.venv\Scripts\python -m compileall netcredentials_studio
.venv\Scripts\python -m netcredentials_studio
```

## Usage Notes

- Use this tool only on networks and captures you own or are explicitly authorized to audit.
- Live capture on Windows usually requires Administrator privileges.
- Captured secrets remain in memory until the session is cleared or the application exits, unless you export them.
- The encrypted export feature writes both the encrypted payload and a separate `.key` file beside it.

## Documentation

Open the local help set at [`docs/help/index.html`](docs/help/index.html), or use the in-app `Help` menu.

## Licensing

The canonical license text remains in the root [`LICENSE`](LICENSE) file. The GitHub-facing [`LICENSE.md`](LICENSE.md) file summarizes that arrangement for repository visitors.
