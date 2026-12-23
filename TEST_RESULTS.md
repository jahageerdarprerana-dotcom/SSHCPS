# SSHCPS Security Test Results

| Test | Expected result | Demonstrated result |
|---|---|---|
| Normal HTTP request | Allowed | HTTP 200 |
| Normal login request | Allowed | HTTP 200 |
| Cross-Site Scripting (XSS) | Blocked | HTTP 403 |
| SQL Injection | Blocked | HTTP 403 |
| Path Traversal | Rejected | HTTP 400 |
| Login rate limiting | Excess requests restricted | HTTP 429 |
| Threat monitoring | Threat events recorded | Confirmed |
| Packet monitoring | Packet metadata collected | Confirmed |
| AI anomaly analysis | Anomaly decisions and explanations stored | Confirmed |
| Security notifications | Threat notifications displayed | Confirmed |
| Response audit trail | Response events recorded and exported | Confirmed |
| Temporary IP blocking | Qualifying public IPs blocked temporarily | Controlled test demonstrated |

## Important Notes

- Temporary blocking was demonstrated using a controlled test IP, not a confirmed external attacker.
- Local and private IP addresses are excluded from automatic blocking.
- Packet capture is limited to configured monitoring interfaces.
- AI anomaly detection indicates unusual traffic; it does not independently prove an attack.
- These results describe a local proof-of-concept implementation.
