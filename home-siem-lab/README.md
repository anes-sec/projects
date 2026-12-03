# Home SIEM Lab — SSH Brute-Force Detection with the ELK Stack + Automated Threat Intel Enrichment

A home lab project simulating a real SOC (Security Operations Center) workflow: attack simulation, log collection, detection engineering, incident response, and security automation — built entirely on personal hardware.

## Overview

This project simulates an SSH brute-force attack against a target server, detects it using a self-hosted SIEM (Elasticsearch + Kibana), and enriches the finding with automated threat intelligence lookups via a custom Python script. It was built to develop and demonstrate practical SOC analyst skills: log analysis, detection engineering, incident documentation, and scripting/automation.

**Why the ELK Stack instead of Splunk?** This project was originally scoped around Splunk, but Splunk does not publish native ARM64 builds — a hard blocker on Apple Silicon (M-series) Macs. Rather than fight cross-architecture emulation, the project pivoted to the ELK Stack (Elasticsearch, Logstash/Filebeat, Kibana), which has native ARM64 support and is equally widely used in real-world SOC environments. The core skills — log ingestion, detection logic, alerting — are the same regardless of which SIEM tool sits on top.

## Architecture

```
 ┌─────────────────┐         SSH brute-force           ┌──────────────────────┐
 │   Kali Linux     │ ──────────(Hydra)────────────▶  │   Ubuntu Server       │
 │   (attacker VM)  │                                  │   (target VM)         │
 └─────────────────┘                                   │                       │
                                                       │  /var/log/auth.log    │
                                                       │        │              │
                                                       │        ▼              │
                                                       │    Filebeat           │
                                                       │        │              │
                                                       └────────┼──────────────┘
                                                                ▼
                                                   ┌─────────────────────────┐
                                                   │  Elasticsearch (Docker)  │
                                                   │  + Kibana (Docker)       │
                                                   │  + Detection Rule        │
                                                   └─────────────────────────┘
                                                                │
                                                                ▼
                                              Alert fires → threat_intel_check.py
                                              enriches the attacker IP via AbuseIPDB
```

The Kali Linux attacker VM ran in VirtualBox on a Windows 11 desktop PC. The Ubuntu Server target VM ran in VirtualBox on a MacBook Pro (Apple Silicon). Both physical machines sat on the same home network, with each VM bridged onto that network so the two VMs could reach each other directly, just as two machines would on a real internal network. Elasticsearch and Kibana run as Docker containers on the Ubuntu VM.

## Tools & Technologies

- **VirtualBox** — virtualization for the Kali and Ubuntu VMs
- **Kali Linux** — attacker machine, running Hydra
- **Ubuntu Server 26.04** — target machine, generates real SSH auth logs
- **Docker** — runs Elasticsearch and Kibana as containers
- **Elasticsearch** — stores and indexes log data
- **Kibana** — search, visualization, and alerting on top of Elasticsearch
- **Filebeat** — lightweight log shipper, forwards `/var/log/auth.log` to Elasticsearch
- **Hydra** — brute-force/password-guessing tool used to simulate the attack
- **Python 3 + Requests** — custom automation script for threat intelligence lookups
- **AbuseIPDB API** — free threat intelligence data source

## Setup Walkthrough

### 1. Virtual Machines

Two VMs on two separate physical machines were used:
- **Kali Linux** (attacker) — VirtualBox VM on a Windows 11 desktop PC
- **Ubuntu Server 26.04** (target) — VirtualBox VM on a MacBook Pro (Apple Silicon), built as ARM64 to match the host's processor

Both VMs were switched from VirtualBox's default **NAT** networking to **Bridged Adapter** mode, so each VM receives a real IP address on the home network rather than being isolated behind its host machine. This let the Kali VM (on the Windows PC) and the Ubuntu VM (on the Mac) reach each other directly over the network, the same way two machines would on a real internal company network.

### 2. Docker + Elasticsearch + Kibana

Docker was installed on the Ubuntu VM:
```bash
sudo apt update
sudo apt install -y docker.io
sudo usermod -aG docker $USER
```

Elasticsearch and Kibana were run as containers on a shared Docker network:
```bash
docker network create elastic

docker run -d --name elasticsearch --net elastic -p 9200:9200 -p 9300:9300 \
  -e "discovery.type=single-node" \
  -e "xpack.security.enabled=false" \
  -e "ES_JAVA_OPTS=-Xms1g -Xmx1g" \
  docker.elastic.co/elasticsearch/elasticsearch:8.15.0

docker run -d --name kibana --net elastic -p 5601:5601 \
  -e "ELASTICSEARCH_HOSTS=http://elasticsearch:9200" \
  docker.elastic.co/kibana/kibana:8.15.0
```

Security (`xpack.security.enabled=false`) was disabled to simplify setup for a single-user home lab — not a practice suitable for production.

**Note:** Elasticsearch requires a Linux kernel setting (`vm.max_map_count`) to be raised above its default, or the container will crash with an out-of-memory-style exit code:
```bash
sudo sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf
```

### 3. Shipping Logs with Filebeat

Filebeat was installed directly on the Ubuntu VM (not in Docker) so it has native access to the host's log files:
```bash
curl -L -O https://artifacts.elastic.co/downloads/beats/filebeat/filebeat-8.15.0-arm64.deb
sudo dpkg -i filebeat-8.15.0-arm64.deb
```

Configured in `/etc/filebeat/filebeat.yml` to read `/var/log/auth.log` and ship to Elasticsearch at `localhost:9200`. The built-in `system` module was enabled with its `auth` fileset turned on:
```bash
sudo filebeat modules enable system
sudo filebeat setup -e
sudo systemctl start filebeat
sudo systemctl enable filebeat
```

### 4. Building the Detection

In Kibana, a data view was created for the `filebeat-*` index pattern, and the logs were explored in **Discover** to identify a reliable field/pattern for detecting failed SSH logins.

**Finding:** Ubuntu 26.04's newer OpenSSH renames its process to `sshd-session`, which Filebeat's default parser did not reliably match against the classic `Failed password for ... from ...` log format. Instead, the PAM-level log line proved more reliable and equally useful, since it includes the source IP:
```
pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.50.186 user=vboxuser
```

A Kibana **Elasticsearch query rule** was built around this pattern:
- **Query:** `message: "authentication failure"`
- **Threshold:** fires when count is **above 3**
- **Time window:** **5 minutes**

### 5. Simulating the Attack

From the Kali VM, a small custom password wordlist was created (containing common weak passwords plus the real password, to guarantee a realistic "success" outcome):
```bash
nano ~/passlist.txt
```

Hydra was then run against the target's SSH service:
```bash
hydra -l vboxuser -P ~/passlist.txt ssh://192.168.50.181
```

- `-l vboxuser` — target a single, known username
- `-P ~/passlist.txt` — try each password in the wordlist
- `ssh://<ip>` — target protocol and host

**Result:** Hydra found the correct password after several attempts. Four failed authentication events were logged within roughly 11 milliseconds of each other — a clear automated-attack signature, distinct from normal human login behavior.

### 6. Confirming the Detection Fired

The detection rule's threshold (>3 failures in 5 minutes) was exceeded by the attack. Kibana's **Alerts** view confirmed **1 alert generated**, validating the full pipeline end-to-end: real attack → real log → real detection.

### 7. Threat Intelligence Automation

A Python script (`threat_intel_check.py`) was built to automate IP reputation lookups against the AbuseIPDB API — the kind of manual lookup a SOC analyst would otherwise do by hand for every alert.

```bash
export ABUSEIPDB_API_KEY="your-key-here"
python3 threat_intel_check.py 192.168.50.186   # the attacker's IP
python3 threat_intel_check.py 1.1.1.1          # known public IP, for validation
```

The script correctly identifies private/RFC1918 IP addresses (like the lab's attacker IP) and explains that public threat intel doesn't cover them, rather than erroring out — while still returning full, real data for genuine public IPs. This distinction is called out explicitly because it reflects a real limitation of home-lab environments: the attacker IP here is local, so a production deployment against real external attackers is where this script provides its full value.

## Files in This Repository

| File | Purpose |
|---|---|
| `threat_intel_check.py` | Python automation script for AbuseIPDB IP reputation lookups |
| `incident_report.md` | Formal incident report documenting the simulated attack and detection |
| `README.md` | This file |

## Skills Demonstrated

- Linux system administration (Ubuntu Server, SSH, systemd, kernel tuning)
- Docker containerization and networking
- SIEM deployment and configuration (Elasticsearch, Kibana, Filebeat)
- Log analysis and detection engineering (building a real alert from raw log data)
- Offensive security basics (Kali Linux, Hydra, brute-force attack simulation)
- Incident response documentation
- Python scripting and API integration (threat intelligence automation)
- Cross-platform troubleshooting (resolving ARM64/x86_64 architecture incompatibilities on the Apple Silicon host, and networking two VMs across two separate physical machines)

## What I'd Do Next

- Extract the source IP into its own indexed Elasticsearch field (via a Grok pattern or ingest pipeline) to enable true per-IP grouping/alerting, rather than a global count.
- Add a second detection: port scanning or unusual outbound traffic.
- Automate the response — trigger a firewall rule to block the offending IP automatically when the alert fires.
- Deploy `fail2ban` on the target and demonstrate the attack being blocked after N attempts.
- Re-run the project against a Windows target to broaden log source coverage (Windows Event Logs vs. Linux syslog).
