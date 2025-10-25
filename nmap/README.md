# 🔍 Automated Nmap Scan Script

This script automates different levels of **Nmap scanning** (Quick, Basic, Full, UDP, Vulnerability, and Recon) for penetration testing and security assessments. It helps performing structured reconnaissance with organized outputs.

---

## 🧩 Features

- **Quick scan** – Fast top ports scan
- **Basic scan** – Includes service detection & version info
- **Full scan** – All TCP ports
- **UDP scan** – Detects open UDP services
- **Vulnerability scan** – Uses `vulners.nse` to identify CVEs
- **Recon mode** – Optionally runs tools like `gobuster`, `nikto`, `sslscan`, etc.
- Generates organized **output folders** for each target (`IP/nmap`, `IP/recon`)

---

## ⚙️ Requirements

Install the required tools before running the script.

### For Debian / Ubuntu:

```bash
sudo apt update
sudo apt install -y nmap libxml2-utils
```

### For Rocky Linux / CentOS / Fedora:

```bash
sudo dnf install -y nmap libxml2
```

> Optional Recon Tools (if you use recon mode): `gobuster`, `nikto`, `sslscan`, `enum4linux`, `snmpwalk`, etc.

---

## 🚀 Usage

### 1️⃣ Save the script
Create a file named `nmap_scan.sh`:

```bash
nano nmap_scan.sh
```

Paste the script inside and save (`Ctrl + O`, `Enter`, `Ctrl + X`).

### 2️⃣ Make it executable

```bash
chmod +x nmap_scan.sh
```

### 3️⃣ Run the script

```bash
./nmap_scan.sh <TARGET-IP> <TYPE>
```

#### Scan types (case-insensitive)
- `Quick`
- `Basic`
- `UDP`
- `Full`
- `Vulns`
- `Recon`
- `All`

---

## 💡 Examples (ready-to-copy)

> Replace `192.168.1.10` with your authorized target IP.

### Quick (fast top-port discovery)
```bash
./nmap_scan.sh 192.168.1.10 Quick
```
**What it does:** runs a fast `-T4 --open` top-port scan and writes `Quick_192.168.1.10.nmap` and `Quick_192.168.1.10.xml` under `192.168.1.10/nmap/`.

### Basic (service & script for discovered ports)
```bash
./nmap_scan.sh 192.168.1.10 Basic
```
**What it does:** ensures Quick exists, then runs `-sCV` on discovered ports and writes `Basic_192.168.1.10.nmap` and `.xml`.

### Full (all TCP ports — can be noisy)
```bash
sudo ./nmap_scan.sh 192.168.1.10 Full
```
**What it does:** runs `-p-` (all ports), finds any new ports not in Quick, and runs `-sCV` against those ports. Output: `Full_192.168.1.10.nmap` & `.xml`.

### UDP (requires root for best results)
```bash
sudo ./nmap_scan.sh 192.168.1.10 UDP
```
**What it does:** runs `-sU` and then `-sCVU` scripts on any open UDP ports found. Output: `UDP_192.168.1.10.nmap` & `.xml`.

### Vulnerability (nmap scripts + vulners)
```bash
sudo ./nmap_scan.sh 192.168.1.10 Vulns
```
**What it does:** runs `--script vulners` (if `vulners.nse` installed) and nmap `vuln` script against discovered ports. Outputs: `CVEs_*.nmap`, `Vulns_*.nmap` and XML versions.

### Recon (generate recon commands and optionally run)
```bash
./nmap_scan.sh 192.168.1.10 Recon
```
**What it does:** creates `nmap/Recon_192.168.1.10.txt` with suggested commands (gobuster, nikto, sslscan, smb tools, dnsrecon, etc.) and prompts whether to run them.

### All (run everything sequentially)
```bash
sudo ./nmap_scan.sh 192.168.1.10 All
```
**What it does:** runs Quick → Basic → UDP → Full → Vulns → Recon and stores all outputs under `192.168.1.10/`.

---

## 📂 Output Structure (example)

```
192.168.1.10/
├── nmap/
│   ├── Quick_192.168.1.10.nmap
│   ├── Quick_192.168.1.10.xml
│   ├── Basic_192.168.1.10.nmap
│   ├── Full_192.168.1.10.nmap
│   ├── CVEs_192.168.1.10.nmap
│   └── Vulns_192.168.1.10.nmap
└── recon/
    ├── gobuster_
    ├── nikto_
    └── sslscan_
```

You can open `.nmap` files in any text editor for human-readable output. XML files are used by the script for parsing and programmatic processing.

---

## 🧠 Notes

- Some scans (especially UDP and Vulnerability) require **root privileges** — use `sudo`.
- XML output files (`.xml`) are parsed internally to extract port lists.
- Ensure you have permission to scan the target.

---

## ⚠️ Legal Disclaimer
This script is for **educational and authorized penetration testing only**. Do **NOT** scan systems or networks without explicit permission. Unauthorized scanning is **illegal and unethical**.

---

## 👨‍💻 Developed by

**Al Noman**  
Cybersecurity & DevSecOps Professional 🛡️

