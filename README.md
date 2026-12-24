# Password Strength Analyzer

A web application built with Python, Flask, and SQLite that evaluates password strength, suggests stronger alternatives, and prevents password reuse using salted cryptographic hashing.

## Features

- **Length, Complexity & Uniqueness Checks**: Evaluates character length, uppercase/lowercase letters, digits, special characters, common password matches, sequential/repeated patterns, and Shannon-style pool entropy.
- **Stronger Password Suggestions**: Generates cryptographically random passwords and memorable passphrases using Python's `secrets` module.
- **Password Reuse Prevention (SQLite)**: Stores salted PBKDF2-HMAC-SHA256 hashes (`100,000` iterations, 16-byte random salt per entry) so previously used passwords can be detected without ever storing plaintext.

## Project Structure

- `app.py` - Flask server and JSON API endpoints (`/api/analyze`, `/api/save`, `/api/generate`, `/api/history`)
- `analyzer.py` - Password strength scoring, entropy estimation, pattern detection, and suggestion generator
- `database.py` - SQLite setup, PBKDF2-HMAC-SHA256 hashing, and password reuse checks
- `templates/index.html` - Web interface
- `static/style.css` - Page styling
- `static/script.js` - Live password analysis and history updates
- `tests/test_analyzer.py` - Unit tests for analyzer and database logic

## Setup & Run

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Start the server:
   ```bash
   python app.py
   ```

3. Open `http://127.0.0.1:5000` in your browser.

## Running Tests

```bash
python -m unittest discover -s tests
```
