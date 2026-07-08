#!/usr/bin/env python3
import socket
import subprocess
import platform
import threading
import time
import json
import sys
from datetime import datetime
from ipaddress import ip_address, ip_network

# ========== CONFIGURATION ==========
TIMEOUT = 1.0           # Timeout for port connections (seconds)
PING_TIMEOUT = 1        # Timeout for ping (seconds)
MAX_THREADS = 100       # Max concurrent threads
# ====================================

# ANSI colors for pretty output
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
RESET = "\033[0m"


def get_os():
    """Detect the operating system."""
    return platform.system().lower()


def ping_host(ip):
    """
    Ping a single IP address.
    Returns: (is_alive, ttl) or (False, None)
    """
    os_name = get_os()
    
    if os_name == "windows":
        cmd = ["ping", "-n", "1", "-w", str(PING_TIMEOUT * 1000), ip]
    else:  # Linux / macOS / Unix
        cmd = ["ping", "-c", "1", "-W", str(PING_TIMEOUT), ip]
    
    try:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2)
        if result.returncode == 0:
            output = result.stdout.decode()
            if "ttl=" in output.lower():
                start = output.lower().find("ttl=") + 4
                end = output.find(" ", start)
                ttl = int(output[start:end])
                return True, ttl
            return True, None
        return False, None
    except subprocess.TimeoutExpired:
        return False, None
    except Exception:
        return False, None


def guess_os(ttl):
    """
    Guess the operating system based on TTL value.
    TTL is the number of hops (time to live) in the ICMP reply.
    """
    if ttl is None:
        return "Unknown"
    if ttl <= 64:
        return "Linux / Unix / macOS"
    elif ttl <= 128:
        return "Windows"
    elif ttl <= 255:
        return "Cisco / Network Device"
    else:
        return "Unknown"


def scan_port(ip, port):
    """
    Attempt a TCP connection to a single port.
    Returns: True if open, False if closed/filtered.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        result = sock.connect_ex((ip, port))
        sock.close()
        return result == 0
    except socket.error:
        return False


def scan_ports_thread(ip, ports, open_ports, lock):
    """
    Thread target: scan a list of ports for a given IP.
    """
    for port in ports:
        if scan_port(ip, port):
            with lock:
                open_ports.append(port)


def scan_ports(ip, port_range, max_threads=MAX_THREADS):
    """
    Scan a range of ports on a target IP using multithreading.
    port_range: tuple (start_port, end_port)
    """
    start_port, end_port = port_range
    open_ports = []
    lock = threading.Lock()
    
    total_ports = end_port - start_port + 1
    ports_per_thread = max(1, total_ports // max_threads)
    threads = []
    
    for i in range(0, total_ports, ports_per_thread):
        chunk_start = start_port + i
        chunk_end = min(start_port + i + ports_per_thread - 1, end_port)
        port_chunk = list(range(chunk_start, chunk_end + 1))
        thread = threading.Thread(
            target=scan_ports_thread,
            args=(ip, port_chunk, open_ports, lock)
        )
        threads.append(thread)
        thread.start()
    
    for thread in threads:
        thread.join()
    
    return sorted(open_ports)


def scan_network(network_prefix, port_range, start=1, end=254):
    """
    Scan an entire subnet for live hosts and their open ports.
    network_prefix: e.g., "192.168.1" (the first three octets)
    """
    results = []
    print(f"\n{BLUE}🔍 Scanning network {network_prefix}.0/24...{RESET}\n")
    
    for i in range(start, end + 1):
        ip = f"{network_prefix}.{i}"
        print(f"{YELLOW}▶ Checking {ip}...{RESET}", end="", flush=True)
        
        is_alive, ttl = ping_host(ip)
        if not is_alive:
            print(f" {RED}❌ Host down{RESET}")
            continue
        
        os_guess = guess_os(ttl)
        print(f" {GREEN}✅ Host up{RESET} | TTL: {ttl} | OS: {os_guess}")
        
        print(f"   {BLUE}🔎 Scanning ports {port_range[0]}-{port_range[1]}...{RESET}")
        open_ports = scan_ports(ip, port_range)
        
        result = {
            "ip": ip,
            "ttl": ttl,
            "os": os_guess,
            "open_ports": open_ports,
            "timestamp": datetime.now().isoformat()
        }
        results.append(result)
        
        if open_ports:
            print(f"   {GREEN}✅ Open ports:{RESET} {', '.join(map(str, open_ports))}")
        else:
            print(f"   {YELLOW}⚠️  No open ports found in range{RESET}")
        print()
    
    return results


def export_results(results, filename="scan_results"):
    """Export scan results to JSON and TXT files."""
    # Export to JSON
    json_filename = f"{filename}.json"
    with open(json_filename, "w") as f:
        json.dump(results, f, indent=4)
    print(f"{GREEN}✅ Results exported to {json_filename}{RESET}")
    
    # Export to TXT (human-readable)
    txt_filename = f"{filename}.txt"
    with open(txt_filename, "w") as f:
        f.write(f"Network Scan Results\n")
        f.write(f"Date: {datetime.now()}\n")
        f.write(f"{'='*60}\n\n")
        for host in results:
            f.write(f"IP Address: {host['ip']}\n")
            f.write(f"OS Guess: {host['os']} (TTL: {host['ttl']})\n")
            f.write(f"Open Ports: {host['open_ports'] if host['open_ports'] else 'None'}\n")
            f.write(f"Timestamp: {host['timestamp']}\n")
            f.write(f"{'-'*60}\n")
        f.write(f"Total hosts found: {len(results)}\n")
    print(f"{GREEN}✅ Results exported to {txt_filename}{RESET}")


def validate_ip(ip_str):
    """Check if a string is a valid IP address."""
    try:
        ip_address(ip_str)
        return True
    except ValueError:
        return False


def main():
    """Main interactive function."""
    print("""
╔═══════════════════════════════════════════════════╗
║              🌐 NETWORK SCANNER                   ║
║                                                   ║
║  A lightweight network discovery & port scanner   ║
║                                                   ║
╚═══════════════════════════════════════════════════╝
    """)
    
    # Get network prefix
    while True:
        network = input("📡 Enter network prefix (e.g., 192.168.1): ").strip()
        if network and all(part.isdigit() for part in network.split('.')) and len(network.split('.')) == 3:
            break
        print("❌ Invalid format. Please use format: xxx.xxx.xxx (e.g., 192.168.1)")
    
    # Get port range
    while True:
        port_range_input = input("🔌 Enter port range to scan (e.g., 1-1024 or 1-65535): ").strip()
        try:
            start, end = map(int, port_range_input.split('-'))
            if 1 <= start <= end <= 65535:
                break
            print("❌ Ports must be between 1 and 65535")
        except ValueError:
            print("❌ Invalid format. Use: start-end (e.g., 1-1024)")
    
    # Optional: custom IP range
    custom_range = input("🔄 Scan specific IP range? (e.g., 1-50) [Press Enter for full 1-254]: ").strip()
    if custom_range:
        try:
            start_ip, end_ip = map(int, custom_range.split('-'))
            if 1 <= start_ip <= end_ip <= 254:
                ip_start, ip_end = start_ip, end_ip
            else:
                print("⚠️  Invalid range, using 1-254")
                ip_start, ip_end = 1, 254
        except ValueError:
            print("⚠️  Invalid format, using 1-254")
            ip_start, ip_end = 1, 254
    else:
        ip_start, ip_end = 1, 254
    
    # Run the scan
    start_time = time.time()
    results = scan_network(network, (start, end), start=ip_start, end=ip_end)
    elapsed = time.time() - start_time
    
    # Summary
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{GREEN}✅ Scan completed!{RESET}")
    print(f"📊 Total hosts found: {len(results)}")
    print(f"⏱️  Time taken: {elapsed:.2f} seconds")
    print(f"{BLUE}{'='*60}{RESET}\n")
    
    # Export results
    if results:
        export_choice = input("📁 Do you want to export results? (y/n): ").strip().lower()
        if export_choice == 'y':
            export_results(results)
    else:
        print(f"{YELLOW}⚠️  No active hosts found. Nothing to export.{RESET}")
    
    print("\n👋 Thanks for using Network Scanner!")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️  Scan interrupted by user. Exiting gracefully...")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ An error occurred: {e}")
        sys.exit(1)