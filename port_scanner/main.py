"""Application entry point for Port Scanner & Vulnerability Checker."""

from gui.dashboard import PortScannerDashboard


def main() -> None:
    """Launch the desktop dashboard."""
    app = PortScannerDashboard()
    app.run()


if __name__ == "__main__":
    main()
