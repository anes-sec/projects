# Incident Report: SSH Brute-Force Attack — Home SIEM Lab

**Analyst:** Anes Kupusija
**Date of Incident:** September 2, 2026
**Environment:** Home lab (Kali Linux attacker VM → Ubuntu Server target VM)
**Detection Tool:** Elasticsearch + Kibana (ELK Stack), custom alert rule
**Status:** Resolved (simulated/controlled test — no remediation required)

---

## 1. Summary

A simulated SSH brute-force attack was launched from a Kali Linux VM against an Ubuntu Server VM on the same local network. The attack was detected by a custom Elasticsearch query rule configured in Kibana, which monitors `/var/log/auth.log` (shipped via Filebeat) for repeated authentication failures. The rule's threshold (more than 3 failed authentication events within a 5-minute window) was exceeded, and one alert was successfully generated.

## 2. Timeline

| Time (UTC) | Event |
|---|---|
| 20:18:24.901 | First failed SSH authentication attempt logged (`vboxuser`) |
| 20:18:24.908 | Second failed authentication attempt (11ms later) |
| 20:18:24.908 | Third failed authentication attempt |
| 20:18:24.912 | Fourth failed authentication attempt |
| ~20:19 | Kibana detection rule evaluated the last 5-minute window and fired an alert |

All four failed attempts occurred within roughly **11 milliseconds** of each other, consistent with automated password-guessing tooling rather than manual human login attempts.

## 3. Detection Details

- **Source of detection:** Elasticsearch query rule ("SSH Brute Force Detection") built in Kibana
- **Data source:** `/var/log/auth.log` on the target Ubuntu Server, shipped to Elasticsearch via Filebeat
- **Detection query:** `message: "authentication failure"`
- **Threshold:** Alert fires when more than 3 matching events occur within a 5-minute window
- **Result:** Threshold exceeded; 1 alert generated and confirmed in Kibana's Alerts view

Sample raw log line captured during the attack:
```
pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh
ruser= rhost=192.168.50.186 user=vboxuser
```

## 4. Attack Details

- **Attack tool:** Hydra (password-guessing tool included with Kali Linux)
- **Attack type:** Dictionary-based brute-force against SSH (port 22)
- **Target account:** `vboxuser`
- **Source IP:** `192.168.50.186` (Kali VM, local network)
- **Outcome:** Hydra successfully identified the correct password after testing a small custom wordlist, confirming the account was vulnerable to a weak/guessable password.

Command used:
```
hydra -l vboxuser -P ~/passlist.txt ssh://192.168.50.181
```

## 5. Threat Intelligence Enrichment

The source IP (`192.168.50.186`) was checked against AbuseIPDB using a custom Python automation script (`threat_intel_check.py`). Because this is a private, RFC1918 local network address, no public threat intelligence data exists for it — this is expected behavior, not a tool failure. The same script was validated against a known public IP (`1.1.1.1`) and correctly returned a populated abuse score, confirming the tool functions correctly and would provide meaningful enrichment against a real external attacker IP in a production environment.

## 6. Impact Assessment

- **Confidentiality/Integrity/Availability impact:** None — this was a controlled, self-directed test within an isolated home lab. No production systems or real user data were involved.
- **Would this succeed in a real environment?** Yes, if the target account used a weak password and the SSH service had no rate-limiting, account lockout, or key-based authentication enforced.

## 7. Recommendations

1. **Enforce key-based SSH authentication** and disable password authentication entirely where possible (`PasswordAuthentication no` in `sshd_config`).
2. **Implement account lockout / rate-limiting** (e.g., `fail2ban`) to automatically block IPs after a small number of failed attempts.
3. **Enforce strong password policies** if password authentication must remain enabled.
4. **Tune the detection threshold** for production use — a 5-minute/3-attempt window is appropriate for a low-traffic lab; a real environment may need adjustment based on normal login patterns to reduce false positives.
5. **Add automated blocking** as a next step — integrating the alert with a script that automatically blocks the offending IP via firewall rules would reduce response time from manual to automatic.

## 8. Lessons Learned / Notes

- Filebeat's default "system" module did not reliably parse the newer `sshd-session` process naming used in Ubuntu 26.04's OpenSSH version; the `pam_unix(sshd:auth): authentication failure` log line (which includes the source IP via `rhost=`) proved to be a more reliable detection pattern than the classic `Failed password for ... from ...` line.
- Building this detection end-to-end (log shipping → indexing → query → threshold rule → real attack → confirmed alert) validated the full pipeline, not just individual components in isolation.

---
*This incident was simulated as part of a personal SIEM home-lab project to develop and demonstrate SOC analyst skills including log analysis, detection engineering, and security automation.*
