# ScamSignal🔐

### An Automated Malicious URL Detection & Security Analysis System.

ScamSignal is a Python-based web application designed to analyze URLs and identify potentially malicious or suspicious links before users interact with them.

It combines URL analysis techniques, domain intelligence, redirect inspection, SSL verification & Google Safe Browsing threat intelligence to generate a security assessment with a risk score and detailed findings.

## 🚀 Key Features

### 1. URL Validation and Analysis

- Validates submitted URLs.
- Checks URL structure and protocol.
- Identifies suspicious URL patterns.
- Examines IP-based URLs, URL shorteners and deceptive URL structures.
- Detects suspicious keywords and unusually long URLs.
- Identifies potential brand impersonation and misleading domain patterns.

### 2. Redirect Analysis

- Detects HTTP redirects.
- Tracks the redirect chain.
- Identifies changes in destination domains.
- Detects HTTPS-to-HTTP downgrades.
- Checks for redirect loops.
- Examines the final destination URL.
- Identifies potentially unsafe redirect destinations.

### 3. Google Safe Browsing Integration

Uses Google Safe Browsing API to check URLs against known threat categories:

- Malware
- Social Engineering
- Unwanted Software

### 4. Domain Intelligence

Examines domain-related security information, including:

- Domain registration information through RDAP.
- Domain age indicators.
- Registrar and domain status information.
- DNS and hostname resolution checks.

### 5. SSL and HTTPS Security Analysis

- Checks HTTPS usage.
- Examines SSL certificate validity.
- Identifies SSL verification failures.
- Checks for potentially insecure protocol transitions.

### 6. Risk Assessment

- Calculates an overall URL risk score.
- Classifies URLs into risk levels.
- Generates security findings based on detected indicators.
- Presents analysis results in a structured report.

### 7. PDF Security Report

- Generates downloadable A4 PDF security reports.
- Includes URL analysis results and security findings.
- Provides a formatted record of the security assessment.

## 🛠️ Technology Stack

| Technology               | Purpose                         |
| ------------------------ | ------------------------------- |
| Python                   | Core programming language       |
| Flask                    | Web application framework       |
| HTML5                    | Webpage structure               |
| CSS3                     | User interface styling          |
| JavaScript               | Frontend interactions           |
| Google Safe Browsing API | Threat intelligence             |
| RDAP                     | Domain registration information |
| Requests                 | HTTP requests and URL analysis  |
| Playwright               | PDF report generation           |
| Socket / SSL             | DNS and certificate checks      |


## 📁 Repository Layout

```text
ScamSignal/
│
├── app.py
├── url_analyzer.py
├── threat_intel.py
├── domain_intel.py
├── report_generator.py
│
├── templates/
│   ├── index.html
│   └── result.html
│
├── static/
│   ├── style.css
│   ├── script.js
│   └── favicon1.png
│
├── Screenshots/
│   ├── Homepage.png
│   ├── Safe-url.png
│   ├── Suspicious-url.png
│   ├── Malicious-url.png
│   ├── Redirect-analysis.png
│   ├── Analysis-report1.png
│   └── Analysis-report2.png
│
├── test_api.py
├── test_domain.py
├── test_threat.py
│
├── .gitignore
└── README.md
```

## ⚙️ Installation & Setup

### Prerequisites

- Python 3.x
- Git
- Visual Studio Code (recommended)
- Google Safe Browsing API key

### 1. Clone the repository

```bash
git clone https://github.com/gautami127/ScamSignal.git
```
### 2. Navigate to the project directory

```bash
cd ScamSignal
```
### 3. Create a virtual environment

```bash
python -m venv .venv
```
### 4. Activate the virtual environment

For Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```
### 5. Install project dependencies

Install the Python packages required by the project:

```bash
pip install flask requests python-dotenv tldextract playwright
```
### 6. Configure environment variables

Create a `.env` file in the project root directory.

Add your Google Safe Browsing API key using the environment variable name configured in `threat_intel.py`.

Keep your API key private. Never upload the `.env` file to GitHub.

### 7. Install the Playwright browser

```bash
playwright install chromium
```
### 8. Run the application

```bash
python app.py
```

Open the local Flask address displayed in your terminal, usually:

```text
http://127.0.0.1:5000/
```

## 🧪 Testing

ScamSignal includes separate Python test scripts for testing different components:

- `test_api.py` – API-related testing.
- `test_domain.py` – Domain intelligence testing.
- `test_threat.py` – Threat intelligence testing.

Testing also covers URL validation, suspicious URL patterns, redirect handling and security assessment scenarios.

## 🔒 Security Considerations

- API credentials are stored in environment variables.
- `.env` and virtual environment files are excluded through `.gitignore`.
- URL analysis uses multiple security indicators.
- External threat intelligence is used to supplement local analysis.

## ⚠️ Limitations

- Detection results depend partly on available threat intelligence.
- Newly created or previously unreported malicious URLs may not appear in threat databases.
- Heuristic analysis can produce false positives or false negatives.
- A low risk score does not guarantee that a URL is completely safe.
- Network availability and external API availability can affect analysis.

ScamSignal is an educational cybersecurity project and should not be treated as a replacement for professional security solutions.

## 🔮 Future Enhancements

- User authentication and account management.
- MySQL database integration.
- Persistent scan history.
- Advanced threat intelligence integrations.
- Additional URL detection techniques.

## 👩‍💻 Developer

**-Gautami Chavan! (**&#x43;ybersecurity Student)

Finolex Academy of Management & Technology.

## 📸 Application Preview

### 1. Homepage
![ScamSignal Homepage](Screenshots/Homepage.png)

### 2. Safe URL Detection
![Safe URL Detection](Screenshots/Safe-url.png)

### 3. Suspicious URL Detection
![Suspicious URL Detection](Screenshots/Suspicious-url.png)

### 4. Malicious URL Detection
![Malicious URL Detection](Screenshots/Malicious-url.png)

### 5. Redirect Analysis
![Redirect Analysis](Screenshots/Redirect-analysis.png)

### 6. Security Analysis Report – Part 1
![Analysis Report Part 1](Screenshots/Analysis-report1.png)

### 7. Security Analysis Report – Part 2
![Analysis Report Part 2](Screenshots/Analysis-report2.png)


## 📌 Project Repository

GitHub: [https://github.com/gautami127/ScamSignal](https://github.com/gautami127/ScamSignal)

---

**ScamSignal – Stay Vigilant. Stay Secure.**&#128272;

