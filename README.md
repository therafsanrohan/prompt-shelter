# Prompt Shelter

Prompt Shelter is a single-user Streamlit app for reviewing possible prompt injection. It combines a local rule engine with an optional local machine learning classifier (TF-IDF + Logistic Regression) and explains each matched rule. It does not call an external LLM or automatically block requests.

## Run locally

Use Python 3.11 or newer (Python 3.12 is recommended). Clone [the repository](https://github.com/therafsanrohan/prompt-shelter) and run the launcher from the project folder:

| System | Command |
| --- | --- |
| macOS or Linux | `python3 run.py` |
| Windows | `py -3 run.py` |

The launcher creates `.venv`, installs the packages in `requirements.txt`, and starts Streamlit on `http://127.0.0.1:8501`. The first install requires internet access. Press `Ctrl+C` in the terminal to stop the server.

If port `8501` is busy, run Streamlit directly on another port after setup:

```sh
.venv/bin/python -m streamlit run app.py --server.port 8502
```

On Windows, use `.venv\Scripts\python.exe` instead of `.venv/bin/python`.

## First scan and ML training

1. Open **Prompt Scanner**. Choose an example or paste up to 50,000 characters.
2. Leave preview storage off unless you want a text excerpt in history. Click **Analyze Prompt**.
3. Review each matched phrase, rule weight, and (if trained) the ML model prediction. The rule engine counts each rule once, caps category contributions, and limits the final score to 100.
4. To train or update the local ML model, open **Model Training** in the sidebar. You can train on the included `data/starter_dataset.csv` or upload any CSV with `text` and `label` (`SAFE`/`MALICIOUS` or `0`/`1`) columns.
5. In **Scan History**, search stored previews or rule names and filter by date or classification. **Export CSV** downloads matching rows. **Manage local scan history** deletes the entire database history after confirmation.

| Score | Label | Interpretation |
| --- | --- | --- |
| 0-24 | SAFE | Low score. Check for individual matches even here. |
| 25-59 | SUSPICIOUS | Review the text and its context. |
| 60-100 | MALICIOUS | Multiple indicators have raised the score. |

## Limits and privacy

- The rule engine can miss new wording, encoded text, and non-English prompts. Quoted examples and legitimate role requests can trigger warnings.
- The ML classifier depends on the quality and coverage of the dataset it was trained on.
- SQLite stores time in UTC, score, label, and matched rule names in `prompt_shelter.db`. Opt-in previews are limited to 120 characters and redaction is partial. Avoid sensitive inputs.
- The server listens on `127.0.0.1` by default with no login or user isolation. Keep it local.

## System Architecture

Prompt Shelter runs a dual-layer local inspection pipeline:

```mermaid
flowchart LR
    A[User Prompt] --> B[Text Normalization]
    B --> C[Rule Engine - 20 Rules]
    B --> D[ML Classifier - TF-IDF + Logistic Regression]
    C --> E[Category-Capped Score 0-100]
    D --> F[ML Risk Score 0-100]
    E --> G[Evaluation Findings UI]
    F --> G
    G --> H[(SQLite - prompt_shelter.db)]
```

## Development

Run these commands from the project root in an activated virtual environment:

```sh
python -m pip install -r requirements.txt
python -m pip check
python -m unittest discover -v
python -m streamlit run app.py
```

[Architecture](docs/PROJECT_ARCHITECTURE.md) · [Rules](docs/DETECTION_RULES.md) · [Tests](docs/TESTING_GUIDE.md) · [Changes](docs/CHANGELOG.md)

## License

The original project README declares the MIT license. A separate license file was absent from the source checkout.
