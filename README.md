# SonarQube XML Rule Validator

A web-based tool that replicates SonarQube's XPath rule evaluation engine locally, letting you test and validate XML rules against your code before deploying them to SonarQube.

**Live:** [https://ypu9i20l8i.execute-api.us-west-2.amazonaws.com/prod/](https://ypu9i20l8i.execute-api.us-west-2.amazonaws.com/prod/)

## Features

- **Import Quality Profiles** — Load rules directly from SonarQube quality profile XML exports
- **XPath Rule Evaluation** — Exact port of SonarQube's `XPathCheck.java` with namespace handling and Ant-style file pattern matching
- **Rule Management** — Create, edit, and delete custom XPath rules with severity, type, file patterns, and quick-fix suggestions
- **Deviation Tracking** — Visual "Modified" badge on rules that have been edited from their original quality profile values, with tooltip showing changed fields
- **Inline Results** — Analysis results with syntax-highlighted code snippets, line-level issue markers, and expandable details
- **Markdown Export** — Export analysis results as a Markdown report
- **Dark/Light Theme** — Toggle between dark and light modes

## Architecture

```
tools/sonar-validator/
├── sonar_validator.py   # FastAPI backend — rule parsing, XPath evaluation, persistence
├── index.html           # Single-file frontend — HTML + Tailwind CSS + vanilla JS + CodeMirror
├── rules.json           # Persisted rule catalog (auto-managed)
├── requirements.txt     # Python dependencies
├── template.yaml        # AWS SAM template (Lambda + API Gateway)
├── apprunner.yaml       # AWS App Runner config (alternative)
└── Dockerfile           # Multi-stage Docker build
```

The backend is a single Python/FastAPI application. The frontend is a self-contained HTML file with inline CSS and JavaScript — no build step required.

## Quick Start

### Local Development

```bash
cd tools/sonar-validator

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run the server
python sonar_validator.py
```

The app will be available at `http://localhost:8080`.

### Docker

```bash
cd tools/sonar-validator
docker build -t sonar-validator .
docker run -p 8080:8080 sonar-validator
```

### AWS Lambda (SAM)

The app deploys as a Lambda function behind API Gateway using the [Lambda Web Adapter](https://github.com/awslabs/aws-lambda-web-adapter) layer.

```bash
cd tools/sonar-validator

# Stage build files
mkdir -p /tmp/sonar-validator-build
cp sonar_validator.py index.html rules.json requirements.txt /tmp/sonar-validator-build/

# Build and deploy
sam build --template template.yaml --use-container
sam deploy --guided
```

## Usage

1. **Import a Quality Profile** — Click "Import Quality Profile" and select a SonarQube quality profile XML export
2. **Add Target XML** — Paste XML content or upload a file using the XML editor
3. **Set File Path** — Enter the file path (e.g., `src/main/mule/global.xml`) to auto-filter rules by file pattern
4. **Select Rules** — Check the rules you want to run (matching rules are auto-selected)
5. **Analyze** — Click "Analyze Selected Rules" to evaluate the XPath rules against your XML

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Serve the UI |
| `GET` | `/api/rules` | List all loaded rules |
| `POST` | `/api/rules` | Add a new rule |
| `PUT` | `/api/rules` | Update an existing rule |
| `DELETE` | `/api/rules/{key}` | Delete a rule |
| `POST` | `/api/import-profile` | Import a SonarQube quality profile XML |
| `DELETE` | `/api/profile` | Clear all rules |
| `POST` | `/api/analyze` | Run selected rules against XML content |

## Source Verification

The XPath evaluation engine is a direct port of SonarQube's Java implementation:

- **XPathCheck.java** — Rule evaluation with namespace-aware and namespace-stripped modes
- **WildcardPattern.java** — Ant-style glob matching (`**`, `*`, `?`)
- **XmlParser.java** — XML parsing and namespace resolution

## Tech Stack

- **Backend:** Python 3.12, FastAPI, lxml, uvicorn
- **Frontend:** Vanilla JS, Tailwind CSS, CodeMirror
- **Infrastructure:** AWS Lambda, API Gateway, SAM
