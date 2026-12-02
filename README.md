# BugFlow – Intelligent Software Defect Tracking System

BugFlow is a web-based software defect tracking and management system designed to help development teams report, assign, monitor, and resolve software issues through a centralized platform.

The system provides role-based access, issue lifecycle management, project analytics, reporting, GitHub integration, and CI/CD workflow visibility.

## Features

- **User Authentication:** Secure registration and login.
- **Role-Based Access Control:** Separate access for Admin, Project Manager, Developer, and Tester roles.
- **Issue Management:** Create, assign, update, and track software defects.
- **Dashboard:** View issue statistics and project information.
- **Analytics:** Monitor defect distribution, resolution progress, and project quality.
- **Reports:** View issue summaries, trends, and export report data to CSV.
- **GitHub Integration:** Connect development activities with issue tracking.
- **CI/CD Integration:** Display GitHub Actions workflow information.
- **Testing:** Includes automated test files for application validation.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Database | PostgreSQL |
| Frontend | HTML, CSS, JavaScript |
| API | REST API |
| Version Control | Git, GitHub |
| CI/CD | GitHub Actions |

## Project Structure

```text
BugFlow/
├── .github/
│   └── workflows/
├── static/
│   ├── app.js
│   └── style.css
├── templates/
│   ├── analytics.html
│   ├── dashboard.html
│   ├── issue_detail.html
│   ├── issues.html
│   ├── workspace.html
│   ├── github.html
│   └── ci_cd.html
├── tests/
├── app.py
├── requirements.txt
├── collect_dataset.py
├── import_dataset.py
├── inspect_dataset.py
└── setup_demo_data.py
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Pavansai-2605/BugFlow.git
cd BugFlow
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure the database

Create a PostgreSQL database named `bugflow_db`.

Configure the required database connection and application environment variables in a local `.env` file. Do not upload this file to GitHub.

### 5. Run the application

```bash
python app.py
```

Open the local application address displayed by Flask in your browser.

## Testing

Run the available automated tests using:

```bash
python -m pytest
```

## Repository

GitHub: https://github.com/Pavansai-2605/BugFlow

## License

See the LICENSE file for licensing terms, once the project's release and licensing permissions have been confirmed.
