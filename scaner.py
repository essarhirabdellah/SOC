import os
import hashlib
import time
import logging
import psutil
import requests
import json
from datetime import datetime

# --- Configuration ---
MONITOR_DIRECTORY = "./test_files"  # Directory to monitor for new/changed files
CHECK_INTERVAL = 10                 # Seconds between network/connection checks
LOG_FILE = "security_monitor.log"

# Threat Intelligence API Configuration (Example using VirusTotal v3)
# You must get your own free API key from virustotal.com
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY_HERE" 
VT_API_URL = "https://www.googleapis.com/drive/v3/files" # Placeholder URL structure

# Suspicious ports often used by RATs, Reverse Shells, or Backdoors
SUSPICIOUS_PORTS = {4444, 5555, 8888, 1337, 31337, 5900, 5938}

# --- Logging Setup ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)

def calculate_sha256(file_path):
    """Calculates the SHA256 hash of a file (The package identifier)."""
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        logging.error(f"Error hashing file {file_path}: {e}")
        return None

def query_threat_intel_api(file_hash):
    """
    Queries a Threat Intelligence API (SOC integration) to get malware info.
    Returns the 'effect' (classification/behavior) of the package.
    """
    if VT_API_KEY == "YOUR_VIRUSTOTAL_API_KEY_HERE":
        return {"status": "skipped", "reason": "No API Key configured"}

    # Example structure for VirusTotal v3 API
    headers = {"x-apikey": VT_API_KEY}
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            # Extracting malicious stats and classification (the "effect")
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious_count = stats.get('malicious', 0)
            
            # In a real scenario, you'd parse the 'popular_threat_classification'
            threat_effect = "Unknown/Safe"
            if malicious_count > 5:
                threat_effect = "High Confidence Malware (Trojan/Worm/RAT)"
            elif malicious_count > 0:
                threat_effect = "Suspicious/Potentially Unwanted"
                
            return {"status": "alert", "malicious_count": malicious_count, "effect": threat_effect}
        elif response.status_code == 404:
            return {"status": "clean", "reason": "Hash not found in database"}
        else:
            return {"status": "error", "reason": f"API returned {response.status_code}"}
    except Exception as e:
        return {"status": "error", "reason": str(e)}

def scan_directory_for_malware(directory):
    """Scans a directory, hashes files, and checks them against the Threat Intel API."""
    if not os.path.exists(directory):
        os.makedirs(directory)
        logging.info(f"Created monitoring directory: {directory}")
        return

    for root, _, files in os.walk(directory):
        for file in files:
            file_path = os.path.join(root, file)
            file_hash = calculate_sha256(file_path)
            
            if file_hash:
                logging.info(f"Scanning package: {file_path} | Hash (ID): {file_hash}")
                result = query_threat_intel_api(file_hash)
                
                if result['status'] == 'alert':
                    logging.critical(
                        f"[MALWARE ALERT] File: {file_path} | "
                        f"Hash: {file_hash} | "
                        f"Effect/Classification: {result['effect']} | "
                        f"Detections: {result['malicious_count']}"
                    )
                elif result['status'] == 'clean':
                    logging.info(f"[CLEAN] {file_path} is not in the threat database.")

def monitor_network_connections():
    """
    Monitors active network connections for suspicious behavior, 
    such as remote access tools or reverse shells.
    """
    try:
        # Get all active network connections
        connections = psutil.net_connections(kind='inet')
        for conn in connections:
            if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                remote_ip = conn.raddr.ip
                remote_port = conn.raddr.port
                local_port = conn.laddr.port
                
                # Get the process name associated with the connection
                try:
                    process_name = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    process_name = "Unknown/System"

                # Alert on suspicious ports or unusual external connections
                if remote_port in SUSPICIOUS_PORTS or local_port in SUSPICIOUS_PORTS:
                    logging.critical(
                        f"[NETWORK ALERT] Suspicious Port Detected! | "
                        f"Process: {process_name} (PID: {conn.pid}) | "
                        f"Local: {conn.laddr.ip}:{local_port} -> "
                        f"Remote: {remote_ip}:{remote_port} | "
                        f"Potential RAT or Reverse Shell"
                    )
                # Optional: Alert on non-standard ports for established external connections
                elif remote_port not in {80, 443, 53, 22, 993, 587} and remote_ip not in ['127.0.0.1', '::1']:
                    logging.warning(
                        f"[NETWORK WARNING] Unusual Outbound Connection | "
                        f"Process: {process_name} | "
                        f"Remote: {remote_ip}:{remote_port}"
                    )
    except psutil.AccessDenied:
        logging.error("Access Denied: Run the script as Administrator/root to monitor all network connections.")

def main():
    logging.info("=== Security Monitor Started ===")
    logging.info(f"Monitoring Directory: {os.path.abspath(MONITOR_DIRECTORY)}")
    logging.info("Press Ctrl+C to stop.\n")

    try:
        while True:
            # 1. Scan files for malware via API
            scan_directory_for_malware(MONITOR_DIRECTORY)
            
            # 2. Monitor network for remote access/backdoors
            monitor_network_connections()
            
            # 3. Wait before next cycle
            time.sleep(CHECK_INTERVAL)
            
    except KeyboardInterrupt:
        logging.info("\n=== Security Monitor Stopped by User ===")

if __name__ == "__main__":
    # Note: On Windows/Linux, monitoring all network connections requires Admin/Root privileges.
    main()