# SSHCPS
## Active Web Security Guard & Plain-English SHAP AI Engine

SSHCPS is a web application security monitoring and prevention prototype. It uses a reverse proxy, OWASP ModSecurity Core Rule Set, network packet monitoring, machine-learning anomaly detection, and automated response actions.

## Architecture

1. Nginx – reverse proxy for incoming web requests.
2. ModSecurity + OWASP CRS – detects and blocks common web attacks.
3. Flask demo application – provides test endpoints.
4. HTTP collector – records web request activity.
5. Threat monitor – processes ModSecurity audit events.
6. Packet collector – captures selected network packet metadata.
7. AI analysis – uses Isolation Forest and SHAP explanations.
8. Response engine – temporarily blocks qualifying public source IPs.
9. SQLite – stores traffic, threats, packet data, AI results, and response records.
10. Flask dashboard – displays monitoring data, alerts, notifications, and audit history.

## Security Features

- OWASP CRS-based attack detection.
- XSS and SQL injection blocking.
- Login rate limiting.
- HTTP traffic and packet metadata monitoring.
- AI-based anomaly detection.
- SHAP-based feature explanations.
- Automatic temporary IP blocking for repeated threats.
- Security notifications and response audit trail.
- Dashboard data and CSV exports.

## Technology Stack

- Python and Flask
- Nginx
- ModSecurity
- OWASP Core Rule Set
- SQLite
- Scapy
- Scikit-learn Isolation Forest
- SHAP
- HTML, CSS and JavaScript
- WSL Ubuntu

## Project Structure

- `app.py` – demo web application
- `collector.py` – HTTP traffic collector
- `threat_monitor.py` – ModSecurity event monitor
- `packet_collector.py` – packet collector
- `feature_extractor.py` – AI feature extraction
- `anomaly_detector.py` – anomaly detection
- `shap_explainer.py` – explainability
- `ai_dashboard_updater.py` – dashboard AI analysis
- `ai_scheduler.py` – periodic AI scheduler
- `response_engine.py` – automated response engine
- `attack_simulator.py` – local security test simulator
- `dashboard.py` – monitoring dashboard
- `event_database.py` – database operations
- `sshcps.db` – SQLite database

## Startup

Start the configured services and Python processes in their respective terminals:

1. Nginx
2. Flask demo application
3. HTTP collector
4. Packet collector
5. AI scheduler
6. Dashboard
7. Automatic response engine

Dashboard: http://127.0.0.1:5001

Demo application: http://localhost/

## Important Scope

This is a local proof-of-concept implementation, not a production security gateway. Packet visibility depends on the monitored interfaces. Automated IP blocking is restricted to globally routable addresses; local and private addresses are excluded. The demo login endpoint is not a production authentication system.
## Project Team

- Lalithesh N
- Tanuja L
- Prerana H J
- B Tejas Varun

### Project Guides

- Dr. Jai Singh W.
- Ms. Rakshitha

### Institution

School of Computer Science and Applications
S-VYASA Deemed to be University
