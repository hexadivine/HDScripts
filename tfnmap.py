
#!/usr/bin/env python3

# ============================================================
# TFNMAP: TCP FAST NETWORK MAPPER
# ============================================================

import argparse
import concurrent.futures
import itertools
import os
import shutil
import signal
import subprocess
import sys
import threading

# ============================================================
# COLORS
# ============================================================

RESET = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[96m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
DIM = "\033[90m"

NMAP_COLORS = [
    "\033[96m",       # Cyan
    "\033[92m",       # Green
    "\033[93m",       # Yellow
    "\033[95m",       # Magenta
    "\033[94m",       # Blue
    "\033[91m",       # Red
    "\033[38;5;208m", # Orange
    "\033[38;5;213m", # Pink
    "\033[38;5;45m",  # Turquoise
    "\033[38;5;141m", # Purple
]


# ============================================================
# TERMINAL
# ============================================================

class Terminal:

    def __init__(self):
        self.open_ports = set()
        self.completed = 0
        self.total = 0
        self.lock = threading.RLock()

    def status_line(self):

        percent = (
            self.completed / self.total * 100
            if self.total else 0
        )

        ports = ",".join(
            map(str, sorted(self.open_ports))
        )

        return (
            f"{CYAN}Scan Status: {percent:.2f}%"
            f" | Open Ports:{RESET} {ports or 'None'}"
        )

    def draw(self):

        with self.lock:

            width = shutil.get_terminal_size((120, 20)).columns

            percent = (
                self.completed / self.total * 100
                if self.total else 0
            )

            label = (
                f"Scan Status: {percent:.2f}%"
                f" | Open Ports: "
            )

            ports = ",".join(
                map(str, sorted(self.open_ports))
            ) or "None"

            plain = label + ports

            if len(plain) > width:
                available = max(0, width - 3)
                remaining = max(0, available - len(label))
                ports = ports[:remaining] + "..."

            line = (
                f"{CYAN}{label}{RESET}"
                f"{ports}"
            )

            sys.stdout.write("\r\033[2K" + line)
            sys.stdout.flush()

    def update(self, port=None):

        with self.lock:

            self.completed += 1

            if port is not None:
                self.open_ports.add(port)

            self.draw()

    def log(self, message):

        with self.lock:

            sys.stdout.write("\r\033[2K")
            sys.stdout.write(message + "\n")
            sys.stdout.flush()

            self.draw()

    def start(self, total):

        with self.lock:

            self.total = total
            self.completed = 0

            self.draw()

    def finish(self):

        with self.lock:

            sys.stdout.write("\r\033[2K")
            sys.stdout.write(self.status_line() + "\n")
            sys.stdout.flush()


# ============================================================
# SCANNER
# ============================================================

class Scanner:

    def __init__(
        self,
        target,
        ports,
        threads,
        nmap_threads,
        timeout
    ):

        self.target = target
        self.ports = ports
        self.threads = threads
        self.nmap_threads = nmap_threads
        self.timeout = timeout

        self.terminal = Terminal()
        self.stop_event = threading.Event()

        self.process_lock = threading.Lock()
        self.nmap_processes = set()

    # --------------------------------------------------------
    # NETCAT PORT SCAN
    # --------------------------------------------------------

    def scan_port(self, port):

        if self.stop_event.is_set():
            return None

        try:

            result = subprocess.run(
                [
                    "nc",
                    "-z",
                    "-n",
                    "-w",
                    str(self.timeout),
                    self.target,
                    str(port)
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=self.timeout + 2
            )

            if result.returncode == 0:
                return port

        except subprocess.TimeoutExpired:
            pass

        except Exception as e:

            self.terminal.log(
                f"{RED}[ERROR] Port {port}: {e}{RESET}"
            )

        return None

    # --------------------------------------------------------
    # TERMINATE PROCESS GROUP
    # --------------------------------------------------------

    def terminate_process(self, process):

        if process.poll() is not None:
            return

        try:

            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=1)

        except subprocess.TimeoutExpired:

            try:
                os.killpg(process.pid, signal.SIGKILL)

            except ProcessLookupError:
                pass

            try:
                process.wait(timeout=2)

            except subprocess.TimeoutExpired:
                pass

        except ProcessLookupError:
            pass

    # --------------------------------------------------------
    # NMAP SCAN
    # --------------------------------------------------------

    def nmap_scan(self, port, color):

        if self.stop_event.is_set():
            return

        prefix = f"{color}[NMAP PORT {port}]{RESET}"

        process = None
        output_lines = []

        try:

            process = subprocess.Popen(
                [
                    "nmap",
                    "-sC",
                    "-Pn",
                    "-sV",
                    "-p",
                    str(port),
                    self.target
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                start_new_session=True
            )

            with self.process_lock:
                self.nmap_processes.add(process)

            if self.stop_event.is_set():
                self.terminate_process(process)
                return

            # Capture this process's output independently.
            for line in process.stdout:

                if self.stop_event.is_set():
                    break

                line = line.rstrip()

                # Hide Nmap startup banner.
                if not line or line.startswith("Starting Nmap"):
                    continue

                output_lines.append(line)

            process.wait()

            # Print complete output as one atomic block.
            with self.terminal.lock:

                if self.stop_event.is_set():
                    return

                sys.stdout.write("\r\033[2K")

                for line in output_lines:
                    sys.stdout.write(f"{prefix} {line}\n")

                sys.stdout.flush()

                self.terminal.draw()

        except Exception as e:

            self.terminal.log(
                f"{RED}[ERROR] Nmap port {port}: {e}{RESET}"
            )

        finally:

            if process:

                with self.process_lock:
                    self.nmap_processes.discard(process)

    # --------------------------------------------------------
    # STOP ALL NMAP PROCESSES
    # --------------------------------------------------------

    def stop_nmap(self):

        with self.process_lock:
            processes = list(self.nmap_processes)

        for process in processes:
            self.terminate_process(process)

    # --------------------------------------------------------
    # MAIN SCAN
    # --------------------------------------------------------

    def run(self):

        interrupted = False

        scan_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.threads
        )

        nmap_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.nmap_threads
        )

        scan_futures = []
        nmap_futures = []

        color_cycle = itertools.cycle(NMAP_COLORS)

        previous_sigint = signal.signal(
            signal.SIGINT,
            signal.default_int_handler
        )

        self.terminal.start(len(self.ports))

        try:

            # Submit TCP port scans.
            for port in self.ports:

                if self.stop_event.is_set():
                    break

                future = scan_executor.submit(
                    self.scan_port,
                    port
                )

                scan_futures.append(future)

            # Process results as they complete.
            for future in concurrent.futures.as_completed(
                scan_futures
            ):

                if self.stop_event.is_set():
                    break

                port = future.result()

                if port is not None:

                    self.terminal.update(port)

                    self.terminal.log(
                        f"{GREEN}[OPEN] {port}/tcp{RESET}"
                    )

                    # Start Nmap immediately.
                    nmap_future = nmap_executor.submit(
                        self.nmap_scan,
                        port,
                        next(color_cycle)
                    )

                    nmap_futures.append(nmap_future)

                else:

                    self.terminal.update()

            # Wait for Nmap scans to finish.
            if not self.stop_event.is_set():

                concurrent.futures.wait(nmap_futures)

        except KeyboardInterrupt:

            interrupted = True
            self.stop_event.set()

            # Prevent another Ctrl+C during cleanup.
            signal.signal(signal.SIGINT, signal.SIG_IGN)

            self.terminal.log(
                f"{YELLOW}SCAN INTERRUPTED - CLEANING UP{RESET}"
            )

        finally:

            self.stop_event.set()

            # Cancel pending tasks.
            for future in scan_futures:
                future.cancel()

            for future in nmap_futures:
                future.cancel()

            # Terminate active Nmap processes.
            self.stop_nmap()

            # Wait for running Netcat tasks.
            scan_executor.shutdown(
                wait=True,
                cancel_futures=True
            )

            # Terminate remaining Nmap processes.
            self.stop_nmap()

            nmap_executor.shutdown(
                wait=True,
                cancel_futures=True
            )

            self.terminal.finish()

            signal.signal(
                signal.SIGINT,
                previous_sigint
            )

        return interrupted


# ============================================================
# PORT RANGE PARSER
# ============================================================

def parse_ports(value):

    ports = set()

    try:

        for part in value.split(","):

            part = part.strip()

            if "-" in part:

                start, end = map(int, part.split("-", 1))

                if start < 1 or end > 65535 or start > end:
                    raise ValueError

                ports.update(range(start, end + 1))

            else:

                port = int(part)

                if port < 1 or port > 65535:
                    raise ValueError

                ports.add(port)

    except ValueError:

        raise argparse.ArgumentTypeError(
            "Invalid port range. Example: 1-65535 or 22,80,443"
        )

    return sorted(ports)


# ============================================================
# MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description="NEATMAP - Netcat TCP Scanner with Automatic Nmap"
    )

    parser.add_argument(
        "target",
        help="Target IP address or hostname"
    )

    parser.add_argument(
        "-p",
        "--ports",
        default="1-65535",
        help="Port range (default: 1-65535)"
    )

    parser.add_argument(
        "-t",
        "--threads",
        type=int,
        default=500,
        help="Netcat scanning threads (default: 500)"
    )

    parser.add_argument(
        "--nmap-threads",
        type=int,
        default=5,
        help="Concurrent Nmap scans (default: 5)"
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=1,
        help="Netcat connection timeout in seconds (default: 1)"
    )

    args = parser.parse_args()

    if args.threads < 1 or args.nmap_threads < 1:
        parser.error("Thread counts must be at least 1")

    if args.timeout < 1:
        parser.error("Timeout must be at least 1")

    if not shutil.which("nc"):
        parser.error("Netcat (nc) is not installed")

    if not shutil.which("nmap"):
        parser.error("Nmap is not installed")

    ports = parse_ports(args.ports)

    # --------------------------------------------------------
    # BANNER
    # --------------------------------------------------------

    print(f"{CYAN}{BOLD}")
    print("=" * 60)
    print("                         NEATMAP")
    print("=" * 60)
    print(f"{RESET}")

    print(f" Target       : {args.target}")
    print(f" Port Range   : {args.ports}")
    print(f" Scan Threads : {args.threads}")
    print(f" Nmap Threads : {args.nmap_threads}")
    print(f" Timeout      : {args.timeout}s")

    print(f"{CYAN}{'=' * 60}{RESET}\n")

    scanner = Scanner(
        target=args.target,
        ports=ports,
        threads=args.threads,
        nmap_threads=args.nmap_threads,
        timeout=args.timeout
    )

    interrupted = scanner.run()

    if interrupted:
        sys.exit(130)


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    try:
        main()

    except KeyboardInterrupt:
        print()
        sys.exit(130)
