import json
from pathlib import Path

import pandas as pd
import numpy as np


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

with open(
    BASE_DIR / "device_profiles.json",
    encoding="utf-8"
) as file:
    config = json.load(file)

WINDOW_SECONDS = config["window_seconds"]
DEVICE_PROFILES = config["devices"]


def load_processed_data(filename):
    return pd.read_csv(
        DATA_DIR / filename,
        dtype={"device_id": str}
    )


if __name__ == "__main__":
    train_data = load_processed_data(
        "train_processed.csv"
    )

    test_data = load_processed_data(
        "test_processed.csv"
    )

    print("Number of devices:", len(DEVICE_PROFILES))
    print("Window duration:", WINDOW_SECONDS)
    print("Training data:", train_data.shape)
    print("Testing data:", test_data.shape)
    print("Processed data loaded successfully")