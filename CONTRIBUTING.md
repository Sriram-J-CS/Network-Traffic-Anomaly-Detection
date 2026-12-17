# Contributing to NetSentinel AI

Thank you for your interest in improving **NetSentinel AI**! Contributions that strengthen detection accuracy, forensic capabilities, test coverage, or documentation are welcome.

## Development Workflow

1. **Fork & Clone**
   ```bash
   git clone https://github.com/Sriram-J-CS/Network-Traffic-Anomaly-Detection.git
   cd Network-Traffic-Anomaly-Detection
   ```

2. **Create a Virtual Environment & Install Dependencies**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # Linux / macOS:
   # source .venv/bin/activate
   pip install -r requirements.txt
   pip install pytest
   ```

3. **Create a Feature Branch**
   ```bash
   git checkout -b feat/your-feature-name
   ```

4. **Run Tests Before Submitting**
   ```bash
   python -m pytest -v
   ```

5. **Open a Pull Request**
   - Keep changes focused and well-scoped.
   - Follow existing module structure (`core/`, `gui/`, `tests/`).
   - Never commit runtime databases (`*.db`), exported CSV/TXT reports, or `.joblib` binaries.
