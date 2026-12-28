# Contributing

1. Run `py -3 start.py` once (Mac or Linux: `python3 start.py`). It creates `.venv`. Stop it with Ctrl+C.
2. Install the test tools: `.\.venv\Scripts\python.exe -m pip install -e ".[dev]" ruff==0.17.8`
3. Before you open a pull request, run `.\.venv\Scripts\python.exe -m pytest -q` and `.\.venv\Scripts\python.exe -m ruff check .`

On Mac or Linux, use `.venv/bin/python`.

- Add a test when you change a rule or a check. An error while deciding must mean "no".
- Never commit keys, passwords or real customer data. `.keys/`, `.env` and databases are already ignored.
- Say plainly on the page when something is simulated.
