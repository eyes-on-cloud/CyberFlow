
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
LIVE_CAPTURE_DIR = PROJECT_ROOT / "datasets" / "live_captures"

# Override through the TSHARK_INTERFACE environment variable if needed.
WIFI_INTERFACE = os.getenv("TSHARK_INTERFACE", "5")


class LiveCapture:

    def __init__(self, interface=WIFI_INTERFACE):
        self.interface = interface
        self.process = None
        self.capture_path = None
        self.started_at = None
        self.lock = threading.Lock()

    @staticmethod
    def find_tshark():
        """Find the TShark executable on the current machine."""
        tshark_path = shutil.which("tshark")

        if tshark_path:
            return tshark_path

        # Common Windows installation locations.
        if os.name == "nt":
            candidates = [
                Path(r"C:\Program Files\Wireshark\tshark.exe"),
                Path(r"C:\Program Files (x86)\Wireshark\tshark.exe"),
            ]

            for candidate in candidates:
                if candidate.exists():
                    return str(candidate)

        return None

    def start(self):
        with self.lock:
            if self.process is not None and self.process.poll() is None:
                raise RuntimeError("A live capture is already running.")

            tshark = self.find_tshark()

            if not tshark:
                raise RuntimeError(
                    "TShark is not installed or could not be found. "
                    "Install Wireshark with TShark enabled and ensure "
                    "the executable is available."
                )

            LIVE_CAPTURE_DIR.mkdir(parents=True, exist_ok=True)

            filename = f"live_capture_{int(time.time())}.pcap"
            self.capture_path = LIVE_CAPTURE_DIR / filename

            command = [
                tshark,
                "-i", self.interface,
                "-w", str(self.capture_path)
            ]

            self.process = subprocess.Popen(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True
            )

            time.sleep(1)

            if self.process.poll() is not None:
                error = self.process.stderr.read()
                self.process = None
                raise RuntimeError(f"TShark failed to start: {error}")

            self.started_at = time.time()

            return str(self.capture_path)

    def stop(self):
        with self.lock:
            if self.process is None:
                raise RuntimeError("No capture is running.")

            if self.process.poll() is None:
                self.process.terminate()

                try:
                    self.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)

            capture_path = self.capture_path

            self.process = None
            self.started_at = None

            if not capture_path or not capture_path.exists():
                raise RuntimeError("Capture file was not created.")

            if capture_path.stat().st_size == 0:
                raise RuntimeError("Capture file is empty.")

            return str(capture_path)

    def is_running(self):
        return (
            self.process is not None
            and self.process.poll() is None
        )
