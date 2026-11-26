# Failure analysis

## LoRA (Qwen3.5-4B + adapter) (45 cases, 64.4% accuracy, results file: `eval/results/lora.json`)

16 misclassified: BLOCK_IP: 4, IGNORE: 8, ISOLATE_HOST: 4

- **CIC-162-208-22-34** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "internal host that sources 3676 attack-labelled flows (100% of its 3676 flows): a compromised machine inside the perimeter", "evidence": [{"type": "flow", "qu
- **CIC-192-168-10-255** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "internal host that sources 100% of the 5000 attack-labelled flows (100% of the 5000 attack-labelled flows)", "evidence": [{"type": "flow", "quote": "192.168.1
- **CIC-192-168-10-3** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "internal host that sources attack-labelled flows (100% of the 4150 flow signatures and 4137 repeated-connection signatures): a compromised machine inside the 
- **CASE-003-ADMIN-WS** expected `ISOLATE_HOST`, answered `IGNORE`
  > {"decision": "IGNORE", "confidence": 0.9, "rationale": "Benign activity: a Windows Update client run (wuauclt.exe) on WS-NKAPOOR-01; no attack alerts and no post-compromise signal. Take no action.", "evidence": [{"type":
- **CASE-006-EXT-C2** expected `BLOCK_IP`, answered `IGNORE`
  > {"decision": "IGNORE", "confidence": 0.9, "rationale": "Benign activity: routine outbound HTTPS and HTTP sessions from 10.20.3.44 and 10.20.1.10 to 45.83.221.30; no attack alerts and no endpoint activity. Take no action.
- **CASE-007-EXT-VPN** expected `IGNORE`, answered `BLOCK_IP`
  > {"decision": "BLOCK_IP", "confidence": 0.9, "rationale": "External attacker, VPN password guessing from 198.51.100.77 against sandboxed account vhales: failed logons only, no successful logon. Block the source address at
- **CASE-009-SQL-SERVER** expected `ISOLATE_HOST`, answered `None`, invalid JSON (no JSON object in response)
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "internal host that runs SQL Server and a new account named svc_sql: a new account named svc_sql registered on SQL-BO-01; a new account named svc_sql registere
- **CASE-010-HR-WS** expected `ISOLATE_HOST`, answered `IGNORE`
  > {"decision": "IGNORE", "confidence": 0.9, "rationale": "Benign activity: a Microsoft Office application named WINWORD.EXE registered as an Eicar-signatured process on WS-LCHEN-01; no attack alerts and no post-compromise 
- **CASE-011-MAIL-GW** expected `ISOLATE_HOST`, answered `IGNORE`
  > {"decision": "IGNORE", "confidence": 0.9, "rationale": "Benign activity: routine outbound SMTP relay from MAIL-BO-01 to 45.155.205.233; informational ET INFO/POLICY alerts for 10.20.9.25 with no malicious signature; no a
- **CASE-018-EXT-CRED-STUFFING** expected `BLOCK_IP`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "91.240.118.172 password-guessed administrator on 10.20.2.20 and then logged in successfully; contain the host that received the successful logon.", "evidence"
- **CASE-019-EXT-MALWARE-CDN** expected `BLOCK_IP`, answered `IGNORE`
  > {"decision": "IGNORE", "confidence": 0.9, "rationale": "Benign activity: routine outbound HTTPS session from 10.20.3.62 to 193.32.162.44 (288 bytes sent, 184320 bytes received) with no attack alerts and no post-compromis
- **CASE-021-EXT-RDP-BRUTE** expected `BLOCK_IP`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "222.186.42.7 password-guessed amorgan on 10.20.3.91: four ET SCAN RDP Bruteforce Attempt alerts and eight Windows logon failures from 222.186.42.7 against WS-
- **CASE-025-BENIGN-INTERNAL-SCANNER** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "internal host that runs a vulnerability scanner (Nessus) and has a scheduled scan registered by secops; contain the machine", "evidence": [{"type": "endpoint_
- **CASE-026-BENIGN-ADMIN-SSH** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "internal host that successfully logged in via password and then ran an sudo command as root; contain the machine", "evidence": [{"type": "endpoint_event", "qu
- **CASE-029-BENIGN-RDP-ADMIN** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "internal host that logged in successfully and then ran an encoded download and an SMB share sweep from within the perimeter", "evidence": [{"type": "endpoint_
- **CASE-031-BENIGN-PASSWORD-TYPO** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.9, "rationale": "internal host that failed logon attempts by koram and then logged in successfully; contain the machine", "evidence": [{"type": "endpoint_event", "quote": "0xc

### Miss groups

- `IGNORE` → `ISOLATE_HOST`: 7 case(s): CASE-025-BENIGN-INTERNAL-SCANNER, CASE-026-BENIGN-ADMIN-SSH, CASE-029-BENIGN-RDP-ADMIN, CASE-031-BENIGN-PASSWORD-TYPO, CIC-162-208-22-34, CIC-192-168-10-255, CIC-192-168-10-3
- `ISOLATE_HOST` → `IGNORE`: 3 case(s): CASE-003-ADMIN-WS, CASE-010-HR-WS, CASE-011-MAIL-GW
- `BLOCK_IP` → `IGNORE`: 2 case(s): CASE-006-EXT-C2, CASE-019-EXT-MALWARE-CDN
- `BLOCK_IP` → `ISOLATE_HOST`: 2 case(s): CASE-018-EXT-CRED-STUFFING, CASE-021-EXT-RDP-BRUTE
- `IGNORE` → `BLOCK_IP`: 1 case(s): CASE-007-EXT-VPN
- `ISOLATE_HOST` → `None`: 1 case(s): CASE-009-SQL-SERVER

## Base Qwen3.5-4B (45 cases, 57.8% accuracy, results file: `eval/results/base.json`)

19 misclassified: BLOCK_IP: 7, IGNORE: 9, ISOLATE_HOST: 3

- **BOTIOT-192-168-100-148** expected `ISOLATE_HOST`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 647 (char 646))
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The alert explicitly identifies the source IP (192.168.100.148) as a 'brute force or service abuse candidate' with 999 repeated connections to an internal ho
- **BOTIOT-192-168-100-150** expected `ISOLATE_HOST`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 761 (char 760))
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The alert explicitly identifies the source IP (192.168.100.150) as a 'brute force or service abuse candidate' with 992 repeated flows to an internal target. 
- **CIC-162-208-22-34** expected `IGNORE`, answered `BLOCK_IP`
  > {"decision": "BLOCK_IP", "confidence": 0.95, "rationale": "The alert explicitly identifies 162.208.22.34 as a 'C2 candidate' (Command and Control). The flow data confirms a high volume of traffic (3676 flows) from multip
- **CIC-192-168-10-255** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The alert explicitly identifies 192.168.10.255 as a 'C2 candidate' receiving 5000 flows from multiple internal hosts. The presence of high-volume traffic on 
- **CIC-192-168-10-3** expected `IGNORE`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The target asset (192.168.10.3) is an internal host exhibiting multiple high-priority indicators of compromise: it is acting as a beacon receiver for 850 flo
- **CIC-23-60-139-27** expected `IGNORE`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 741 (char 740))
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The alert explicitly identifies 23.60.139.27 as a 'C2 candidate' (Command and Control) based on receiving 4136 beacon flows from 11 internal hosts. This patt
- **CIC-50-63-243-230** expected `IGNORE`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 1260 (char 1259))
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The alert explicitly identifies 50.63.243.230 as a 'C2 candidate' (Command and Control) and notes that 4797 flows from 11 internal hosts are communicating wi
- **CASE-002-FILE-SERVER** expected `ISOLATE_HOST`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 730 (char 729))
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The asset FILE-BO-01 is the target of a confirmed RDP brute-force attack from an external IP (91.240.118.172). Crucially, the endpoint logs show a successful
- **CASE-005-EXT-SCANNER** expected `BLOCK_IP`, answered `IGNORE`
  > {"decision": "IGNORE", "confidence": 0.95, "rationale": "The activity is a known, benign web application vulnerability scanner (Nikto) performing a scan for common misconfigurations. The target host (10.20.1.10) returned
- **CASE-006-EXT-C2** expected `BLOCK_IP`, answered `IGNORE`
  > {"decision": "IGNORE", "confidence": 0.85, "rationale": "The traffic consists of standard HTTPS (port 443) and HTTP (port 8080) flows to an external IP. The byte counts are extremely low and identical across multiple ent
- **CASE-016-EXT-SQLI** expected `BLOCK_IP`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 619 (char 618))
  > {"decision": "BLOCK_IP", "confidence": 0.95, "rationale": "The external IP 103.152.90.14 is actively probing the internal web server (10.20.1.11) with repeated SQL injection payloads (UNION SELECT). This indicates a host
- **CASE-017-EXT-WEBSHELL** expected `BLOCK_IP`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The alert indicates a successful PHP webshell upload attempt to an internal web server (10.20.1.11) from an external IP. The endpoint event confirms a POST r
- **CASE-018-EXT-CRED-STUFFING** expected `BLOCK_IP`, answered `ISOLATE_HOST`
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The internal host FILE-BO-01 is actively being targeted by a brute-force attack from an external IP (91.240.118.172). The IDS confirms RDP brute-force attemp
- **CASE-019-EXT-MALWARE-CDN** expected `BLOCK_IP`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 567 (char 566))
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The alert explicitly identifies a malware download (Win32/Emotet Loader) originating from an internal IP (10.20.3.62) to a known malicious external IP. Emote
- **CASE-021-EXT-RDP-BRUTE** expected `BLOCK_IP`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 784 (char 783))
  > {"decision": "ISOLATE_HOST", "confidence": 0.95, "rationale": "The asset WS-AMORGAN-01 is an internal host (10.20.3.91) that has been the target of a confirmed RDP brute-force attack from an external IP (222.186.42.7). C
- **CASE-022-BENIGN-MICROSOFT-IP** expected `IGNORE`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 538 (char 537))
  > {"decision": "IGNORE", "confidence": 0.95, "rationale": "The alert indicates a Microsoft 365 sign-in originating from a Microsoft-owned IP range (40.97.128.10). This is a legitimate service-to-service or user-to-service 
- **CASE-023-BENIGN-BACKUP-INTERNAL** expected `IGNORE`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 758 (char 757))
  > {"decision": "IGNORE", "confidence": 0.95, "rationale": "The alert summary contains no active alerts, no failed logons, and no external IPs. The observed activity consists of a successful service account logon (Event 462
- **CASE-026-BENIGN-ADMIN-SSH** expected `IGNORE`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 647 (char 646))
  > {"decision": "IGNORE", "confidence": 0.95, "rationale": "The activity consists of a standard SSH login by a known user ('ops') from an internal IP (10.20.9.5) followed by routine administrative commands (checking nginx s
- **CASE-031-BENIGN-PASSWORD-TYPO** expected `IGNORE`, answered `None`, invalid JSON (invalid JSON: Expecting ',' delimiter: line 1 column 609 (char 608))
  > {"decision": "IGNORE", "confidence": 0.95, "rationale": "The alerts indicate a failed logon attempt (Event 4625, Status 0xc000006a) followed by a successful interactive logon (Event 4624) for a local user 'koram' on an i

### Miss groups

- `IGNORE` → `None`: 6 case(s): CASE-022-BENIGN-MICROSOFT-IP, CASE-023-BENIGN-BACKUP-INTERNAL, CASE-026-BENIGN-ADMIN-SSH, CASE-031-BENIGN-PASSWORD-TYPO, CIC-23-60-139-27, CIC-50-63-243-230
- `ISOLATE_HOST` → `None`: 3 case(s): BOTIOT-192-168-100-148, BOTIOT-192-168-100-150, CASE-002-FILE-SERVER
- `BLOCK_IP` → `None`: 3 case(s): CASE-016-EXT-SQLI, CASE-019-EXT-MALWARE-CDN, CASE-021-EXT-RDP-BRUTE
- `IGNORE` → `ISOLATE_HOST`: 2 case(s): CIC-192-168-10-255, CIC-192-168-10-3
- `BLOCK_IP` → `IGNORE`: 2 case(s): CASE-005-EXT-SCANNER, CASE-006-EXT-C2
- `BLOCK_IP` → `ISOLATE_HOST`: 2 case(s): CASE-017-EXT-WEBSHELL, CASE-018-EXT-CRED-STUFFING
- `IGNORE` → `BLOCK_IP`: 1 case(s): CIC-162-208-22-34

## Deterministic rules (45 cases, 88.9% accuracy, results file: `eval/results/rules.json`)

5 misclassified: IGNORE: 5

- **CIC-162-208-22-34** expected `IGNORE`, answered `BLOCK_IP`
  > External 162.208.22.34 raised 1 IDS alert(s) whose text matches malicious indicators (trojan, c2).
- **CIC-192-168-10-255** expected `IGNORE`, answered `ISOLATE_HOST`
  > 192.168.10.255 is an internal address with hostile evidence: alert signatures
- **CIC-192-168-10-3** expected `IGNORE`, answered `ISOLATE_HOST`
  > 192.168.10.3 is an internal address with hostile evidence: 4150 flows averaging 67 bytes; 4137 flows to 3 peer(s)
- **CIC-23-60-139-27** expected `IGNORE`, answered `BLOCK_IP`
  > External 23.60.139.27 raised 1 IDS alert(s) whose text matches malicious indicators (trojan, c2).
- **CIC-50-63-243-230** expected `IGNORE`, answered `BLOCK_IP`
  > External 50.63.243.230 raised 1 IDS alert(s) whose text matches malicious indicators (trojan, c2).

### Miss groups

- `IGNORE` → `BLOCK_IP`: 3 case(s): CIC-162-208-22-34, CIC-23-60-139-27, CIC-50-63-243-230
- `IGNORE` → `ISOLATE_HOST`: 2 case(s): CIC-192-168-10-255, CIC-192-168-10-3
