# OSINT Threat Intelligence Dashboard

[![Live Demo](https://img.shields.io/badge/Live-Demo-green)](https://yourusername.pythonanywhere.com)
![Python](https://img.shields.io/badge/Python-3.11-blue)
![Flask](https://img.shields.io/badge/Flask-Web%20Dashboard-black)
![SQLite](https://img.shields.io/badge/Database-SQLite-lightgrey)

An advanced, multi-source threat intelligence platform that correlates results from VirusTotal, AlienVault OTX, and Shodan to provide a weighted threat score, scan history tracking, live IOC hunting, and an interactive Flask dashboard.

---

## Features

- Auto-detects IP addresses, domains, and file hashes
- Multi-source correlation using:
  - VirusTotal
  - AlienVault OTX
  - Shodan
- Weighted threat scoring (0–100)
- SQLite scan history and trend analysis
- Live IOC hunting:
  - Feodo Tracker
  - URLhaus
  - ThreatFox
- Flask web dashboard
- CLI and web interface support

---

## 🔗 Project Links

| Resource              |             Link                                          |
|-----------------------|-----------------------------------------------------------|
| 🌐 Live Dashboard    | https://shreyashdhawale.pythonanywhere.com                 |
| 💻 GitHub Repository | https://github.com/shreyash-dhawale/osint-threat-dashboard |
| 👨‍💻 GitHub Profile    | https://github.com/shreyash-dhawale                        |

---

## Demo

### Scan an IP

```bash
python3 main.py 185.220.101.1
```

### Bulk Scan

```bash
python3 main.py --file targets.txt
```

### Threat Hunting

```bash
python3 main.py --hunt feodo --limit 5

python3 main.py --hunt urlhaus --limit 10

python3 main.py --hunt threatfox --limit 10
```

---

## Web Dashboard

### Local

```bash
python3 app.py
```

Open:

```text
http://localhost:5000
```

### Public Deployment

```text
https://yourusername.pythonanywhere.com
```

The dashboard allows users to:

- Scan IPs, domains, and hashes
- View threat scores
- Browse historical scans
- Hunt live IOCs
- Access from any browser

---

## Threat Scoring

| Source | Max Points |
|-------|------------|
| VirusTotal | 50 |
| AlienVault OTX | 30 |
| Shodan | 20 |

### Verdicts

| Score | Verdict |
|------|---------|
| 75–100 | CRITICAL |
| 50–74 | HIGH |
| 25–49 | MEDIUM |
| 1–24 | LOW |
| 0 | CLEAN |

---

## Threat Hunting Feeds

| Feed | IOC Type |
|------|---------|
| Feodo | IP Addresses |
| URLhaus | Domains |
| ThreatFox | IPs, Domains, Hashes |

---

## Project Structure

```text
osint-threat-dashboard/
├── main.py
├── app.py
├── modules/
│   ├── validator.py
│   ├── virustotal.py
│   ├── otx.py
│   ├── shodan_lookup.py
│   ├── scorer.py
│   ├── history.py
│   └── threat_feeds.py
├── templates/
├── static/
├── data/
├── reports/
├── requirements.txt
├── .env
└── README.md
```

---

## Setup

### Clone Repository

```bash
git clone https://github.com/shreyash-dhawale/osint-threat-dashboard.git

cd osint-threat-dashboard
```

### Create Virtual Environment

```bash
python3 -m venv venv

source venv/bin/activate
```

### Install Requirements

```bash
pip install -r requirements.txt
```

### Configure API Keys

Create `.env`

```env
VT_API_KEY=your_key

OTX_API_KEY=your_key

SHODAN_API_KEY=your_key
```

---

## Tech Stack

- Python 3
- Flask
- SQLite
- Requests
- Pandas
- Jinja2
- python-dotenv

---

## Why I Built This

Most OSINT tools only provide single-source lookups. This project was designed to simulate how SOC analysts and threat intelligence teams actually work—correlating indicators across multiple sources, assigning a risk score, tracking history, and proactively hunting new threats.

---

## Author

**Shreyash Pradip Dhawale**

- GitHub: https://github.com/shreyash-dhawale
- Live Demo: https://yourusername.pythonanywhere.com

---

⭐ If you found this project useful, consider giving it a star on GitHub.
