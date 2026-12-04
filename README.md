# ScamShield India

**Pause before you trust. Check before you click.**

ScamShield India is an educational scam-awareness application that analyzes suspicious messages and URLs to identify potential scam indicators.

## Features

- Suspicious message analysis
- URL risk analysis
- Combined message and URL analysis
- Explainable detection findings
- Risk-level summaries
- Automated test coverage

## Technology Stack

- Python
- FastAPI
- HTML, CSS and JavaScript
- Pytest

## Project Structure

    backend/
      app/
      tests/
      ml/
        datasets/
    frontend/

## Testing

Run all tests:

    PYTHONPATH="$PWD" pytest -q

Validate the dataset:

    PYTHONPATH="$PWD" python backend/ml/validate_dataset.py

Run the synthetic benchmark:

    PYTHONPATH="$PWD" python backend/tests/benchmark_metrics.py

## Dataset

The current dataset contains manually authored synthetic examples divided into development and holdout partitions. These are not verified real-world fraud reports.

## Limitations

- Detection indicators do not prove fraud.
- Legitimate messages may contain suspicious wording.
- Some scams may not be detected.
- Synthetic benchmark results do not represent real-world accuracy.
- Never submit passwords, OTPs, or banking credentials.

ScamShield India is an educational decision-support tool, not a guarantee of safety.

## Status

Under active development.
