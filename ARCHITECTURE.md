# SSHCPS System Architecture

```mermaid
flowchart TD
    A[Incoming Web Traffic] --> B[Nginx Reverse Proxy]
    B --> C[ModSecurity + OWASP CRS]
    C -->|Allowed| D[Flask Protected Application]
    C -->|Blocked / Threat| E[ModSecurity Audit Log]

    B --> F[Nginx Access Log]
    E --> G[Threat Monitor]
    F --> H[HTTP Collector]

    A --> I[Packet Collector]

    G --> J[(SQLite Database)]
    H --> J
    I --> J

    J --> K[Feature Extraction]
    K --> L[Isolation Forest]
    L --> M[SHAP Explanation]
    M --> J

    J --> N[Automatic Response Engine]
    N --> O[Temporary IP Blocking]
    O --> B
    N --> P[Security Notifications]
    N --> Q[Response Audit Trail]

    J --> R[Flask Security Dashboard]
    P --> R
    Q --> R
