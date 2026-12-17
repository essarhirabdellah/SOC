# 🛡️ Endpoint & Network Security Monitor

## 📖 Project Description
This project is an educational Proof-of-Concept (PoC) security monitoring tool built in Python. It is designed to demonstrate the core architecture of Endpoint Detection and Response (EDR) and Network Intrusion Detection Systems (NIDS). 

The tool continuously monitors a specified directory for files, calculates their cryptographic hashes, and queries a Threat Intelligence API to identify malware. Simultaneously, it monitors active network connections to detect suspicious outbound traffic, Remote Access Trojans (RATs), or reverse shells.

### ✨ Key Features
* **File Integrity & Malware Scanning:** Calculates SHA-256 hashes of files to create unique identifiers.
* **SOC / Threat Intel Integration:** Queries the VirusTotal API to determine the classification and "effect" of a file (e.g., Trojan, Worm, RAT).
* **Network Connection Monitoring:** Inspects active network connections and flags suspicious ports commonly used by backdoors.
* **Continuous Background Execution:** Runs in an infinite loop, logging all activities and alerts to both the console and a log file.

---

## 🛠️ Prerequisites

Before using this tool, ensure you have the following:
1. **Python 3.7+** installed on your system.
2. **Administrator / Root Privileges** (Required to monitor all network connections).
3. A free **VirusTotal API Key** (Get one at [virustotal.com](https://www.virustotal.com/)).

---

## 📦 Installation

1. Clone or download this project to your local machine.
2. Open your terminal or command prompt and install the required Python libraries:
   ```bash
   pip install psutil requests
