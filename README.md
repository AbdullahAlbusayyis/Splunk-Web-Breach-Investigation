# Web Breach & Log Analysis Investigation (Splunk)

Log analysis write-up for a Blue Team CTF challenge organized by the Computer Club at Umm Al-Qura University (UQUCC).

Using **Splunk (SPL)**, I analyzed **32,973** web and authentication log events (`waha_ctf_logs.log`) to trace how an attacker compromised the application, dumped database tables, and accessed the admin panel.
<img width="1904" height="1019" alt="Screenshot 2026-11-28 220425" src="https://github.com/user-attachments/assets/4aaddf69-acf8-4f35-b199-c8f83f30fd4e" />

---

## Investigation Steps & SPL Queries

### 1. Detecting Automated SQL Injection (`sqlmap`)
Filtered for HTTP `500` server errors grouped by `user_agent` to spot automated scanning tools.
```spl
index=main source="waha_ctf_logs.log" status=500 | stats count by user_agent
```
* **Result:** Found **120** automated requests coming from `sqlmap/1.8.2#stable`.
<img width="1913" height="784" alt="Screenshot 2026-11-26 203928" src="https://github.com/user-attachments/assets/f05ae149-b7a9-449b-8bbd-c777c4339e4f" />

---

### 2. Identifying Extracted Database Tables
Checked traffic from the attacker's IP (`192.0.2.45`) and sorted by response size (`bytes`) to see which queries returned the largest data payloads.
```spl
index=main source="waha_ctf_logs.log" src_ip="192.0.2.45" | sort -bytes | head 5 | table bytes q _raw
```
* **Result:** Confirmed `UNION SELECT` payloads dumping four tables: `customers`, `orders`, `users`, and `admins` (up to `233,870 bytes` in a single response).
<img width="1916" height="1016" alt="Screenshot 2026-11-26 204452" src="https://github.com/user-attachments/assets/e5009f61-0d7e-4077-b796-6b8ba54d1a3c" />

---

### 3. Tracking Unauthorized Admin Access
Audited all requests hitting `*admin*` endpoints to separate normal internal admin usage from external access.
```spl
index=main source="waha_ctf_logs.log" page="*admin*" | table _time src_ip user page status
```
* **Result:** Separated legitimate internal traffic (`10.20.0.15`) from external IP `192.0.2.88`, which logged into `/admin/login` and downloaded data via `/admin/export`.
<img width="1877" height="1013" alt="Screenshot 2026-11-26 204657" src="https://github.com/user-attachments/assets/bd8a9f2f-8f5f-43db-aabd-d291273d3cde" />

---

### 4. Distributed Probing & Password Spraying Analysis
Grouped traffic by source IP to identify distributed login/probing activity across multiple addresses.
```spl
index=main source="waha_ctf_logs.log" page="/search" | stats count by src_ip | sort -count
```
* **Result:** Identified coordinated automated requests across multiple external IP addresses.
<img width="1903" height="1010" alt="Screenshot 2026-11-26 204204" src="https://github.com/user-attachments/assets/5e7f3dd6-5411-4c4e-9714-d1dba65dbc36" />

---

## Tools Used
* **SIEM:** Splunk Enterprise (SPL)
* **Focus Areas:** Log Analysis, SQL Injection Forensics, Incident Reconstruction
