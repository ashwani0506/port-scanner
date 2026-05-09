# Port Scanner & Vulnerability Checker

A defensive, educational Python cybersecurity project that scans TCP ports, identifies open and closed services, grabs basic service banners, and provides beginner-friendly vulnerability and hardening hints.

## Features

- Scan a target IP address or domain name
- Custom inclusive TCP port range
- Multithreaded scanning for faster results
- Open and closed port detection
- Banner grabbing for common services
- Service name detection with Python's socket service database
- Basic vulnerability hints for exposed services such as FTP, Telnet, SMB, RDP, databases, and HTTP
- Professional Tkinter dashboard
- Scan progress bar
- Export reports to CSV or TXT
- Logging to `scanner.log`

## Folder Structure

```text
port_scanner/
├── main.py
├── scanner/
│   ├── __init__.py
│   ├── port_scanner.py
│   ├── banner_grabber.py
│   ├── vulnerability_checker.py
├── gui/
│   ├── __init__.py
│   ├── dashboard.py
├── reports/
├── requirements.txt
├── README.md
```

## Networking Concepts

A port is a numbered communication endpoint used by network services. For example, web servers commonly listen on TCP ports 80 and 443, SSH commonly listens on 22, and FTP commonly listens on 21.

TCP port scanning checks whether a service accepts a network connection on a given port. If a connection succeeds, the port is reported as open. If the connection is refused, times out, or cannot be reached, this tool reports it as closed for simple educational visibility.

Banner grabbing attempts to read a small service response after a connection succeeds. Some services reveal software names, protocol details, or configuration clues. Many modern services return no banner, which is normal.

## Ethical Usage Disclaimer

Use this project only on systems you own, administer, or have explicit permission to test. This tool is designed for defensive learning and asset visibility. It does not execute exploits, brute force credentials, bypass authentication, or perform destructive actions.

Unauthorized scanning may violate laws, contracts, or acceptable-use policies.

## Installation

1. Install Python 3.11 or newer.
2. Open a terminal in the project root.
3. Optional: create and activate a virtual environment.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

4. No third-party packages are required. Tkinter is included with most Python installations.

## Run the GUI

```powershell
cd port_scanner
python main.py
```

Try a safe local scan first:

- Target: `127.0.0.1`
- Start Port: `1`
- End Port: `1024`

You can also scan public test hosts only when their owners explicitly allow it. Keep port ranges small and respectful.

## Screenshots

Add screenshots here after running the application:

```text
screenshots/dashboard.png
screenshots/results.png
```

## Resume-Ready Project Description

Built a Python 3.11 defensive cybersecurity dashboard that performs multithreaded TCP port scanning, service detection, banner grabbing, vulnerability hinting, progress tracking, and CSV/TXT report export. Designed a modular architecture with separate scanner, banner grabbing, vulnerability analysis, and Tkinter GUI layers, including error handling and application logging.

## Security Scope

This project intentionally avoids:

- Exploit execution
- Brute force attacks
- Credential attacks
- Payload fuzzing
- Evasion or stealth behavior

It is a learning and defensive assessment utility.
