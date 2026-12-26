"""CLI script to train and evaluate APIShield AI's Isolation Forest model."""

import json
import os
import sys
from pathlib import Path

os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.services.ml_detector import MODEL_PATH, DATASET_PATH, train_and_save_model


def main() -> None:
    metadata = train_and_save_model(db=None, include_db_traffic=False)
    print(f"Saved dataset : {DATASET_PATH}")
    print(f"Saved model   : {MODEL_PATH}")
    print(f"Backend engine: {metadata['backend_engine']}")
    if metadata.get("sklearn_note"):
        print(f"Note          : {metadata['sklearn_note']}")
    print("Evaluation metrics (held-out labeled validation split):")
    print(json.dumps(metadata["evaluation_metrics"], indent=2))


if __name__ == "__main__":
    main()
