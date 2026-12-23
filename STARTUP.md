# SSHCPS Startup Guide

Open 7 WSL terminals in VS Code.

| Terminal | Component | Command |
|---|---|---|
| 1 | Threat monitor | `cd ~/SSHCPS && sudo python3 threat_monitor.py` |
| 2 | Demo application | `cd ~/SSHCPS && .venv/bin/python app.py` |
| 3 | HTTP collector | `cd ~/SSHCPS && sudo .venv/bin/python collector.py` |
| 4 | Packet collector | `cd ~/SSHCPS && sudo .venv/bin/python packet_collector.py` |
| 5 | AI scheduler | `cd ~/SSHCPS && .venv/bin/python ai_scheduler.py` |
| 6 | Dashboard | `cd ~/SSHCPS && .venv/bin/python dashboard.py` |
| 7 | Response engine | `cd ~/SSHCPS && sudo .venv/bin/python response_engine.py` |

## Nginx

Ensure Nginx is running:

    sudo systemctl start nginx

Check its configuration:

    sudo nginx -t

## Access

- Protected demo application: http://localhost/
- SSHCPS dashboard: http://127.0.0.1:5001

Start each component in its assigned terminal. Keep the terminals running while demonstrating the project.

## Stop

Use Ctrl+C in each running terminal. Stop Nginx with:

    sudo systemctl stop nginx
