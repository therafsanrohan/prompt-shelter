# Prompt Shelter

Prompt Shelter is a single-user Streamlit app for reviewing possible prompt injection. It matches English-language patterns locally and explains each match. It does not call a model or automatically block requests.

## Run locally

Use Python 3.11 or newer. Python 3.12 is recommended. Extract the release ZIP, or clone [the repository](https://github.com/therafsanrohan/prompt-shelter) and check out the version that includes `run.py`. In the project folder, run the command for your system.

| System | Command |
| --- | --- |
| macOS or Linux | `python3 run.py` |
| Windows | `py -3 run.py` |

The launcher creates `.venv`, installs the packages in `requirements.txt`, then starts Streamlit. The first install requires internet access. Open [Prompt Shelter](http://127.0.0.1:8501) on the same computer. Press Ctrl+C in the terminal to stop it.

If the port is busy, open the project folder in a terminal and use `.venv/bin/python -m streamlit run app.py --server.port 8502` after installation. On Windows use `.venv\Scripts\python.exe` in place of `.venv/bin/python`.

## First scan

1. Open **Prompt Scanner**. Choose an example or paste up to 50,000 characters.
2. Leave preview storage off unless you want a text excerpt in history. Click **Analyze Prompt**.
3. Review each matched phrase and rule weight. The engine counts each rule once, caps category contributions, and limits the final score to 100.
4. In **Scan History**, search stored previews or rule names and filter by date or classification. **Export CSV** downloads all matching rows in the selected order, including those on other pages. Overview and Analytics export the selected period.
5. **Manage local scan history** deletes the entire database history after confirmation, including rows hidden by filters. Previously downloaded CSVs remain on your computer.

| Score | Label | Interpretation |
| --- | --- | --- |
| 0–24 | SAFE | Low score. Check for individual matches even here. |
| 25–59 | SUSPICIOUS | Review the text and its context. |
| 60–100 | MALICIOUS | Multiple indicators have raised the score. |

## Limits and privacy

- The scanner can miss new wording, encoded text, and other languages, including Bangla. Quoted examples and legitimate role requests can trigger warnings. In the included data, 23 of 28 positive cases score at least 25. [See the evaluation](docs/DETECTION_EVALUATION.md).
- The Python server processes the text. SQLite stores time in UTC, score, label and matched rule names in `prompt_shelter.db`. Opt-in previews are limited to 120 characters and can contain the entire text of short prompts. Redaction is partial. Avoid sensitive inputs. The app does not encrypt the database.
- The server listens on loopback by default. There is no login, user isolation or access control for scan history. Anyone with access to the app can view, export and delete records. Keep it local.
- Existing database rows retain the scores they received at scan time. The current release adjusts two weights and expands prompt-extraction matching. Historical rows are never rescored.
- Direct Python callers of `analyze_prompt` should check input type and length. For backward compatibility, the function treats empty or non-string inputs as zero matches and scans only the first 50,000 characters. The UI rejects blank or oversized inputs.

## Development

Run these commands from the project root in an activated virtual environment.

```sh
python -m pip install -r requirements.txt
python -m pip check
python -m unittest discover -v
python -m streamlit run app.py
```

[Architecture](docs/PROJECT_ARCHITECTURE.md) · [Rules](docs/DETECTION_RULES.md) · [Tests](docs/TESTING_GUIDE.md) · [Changes](docs/CHANGELOG.md)

## License

The original project README declares the MIT license. A separate license file was absent from the source checkout.
