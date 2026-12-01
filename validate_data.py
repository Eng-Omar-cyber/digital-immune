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
DEVICE_IDS = list(config["devices"].keys())

EXPECTED_COLUMNS = [
    "device_id",
    "window_start",
    "window_end",
    "message_count",
    "message_rate",
    "avg_interval",
    "std_interval",
    "unauthorized_attempts",
    "label",
    "run_id"
]

VALID_LABELS = [
    "normal",
    "flooding",
    "unauthorized_access",
    "anomaly"
]


def validate_dataset(df, name):
    print(f"\n--- {name} Dataset ---")

    print("Shape:", df.shape)

    if df.columns.tolist() != EXPECTED_COLUMNS:
        raise ValueError("Invalid dataset columns")

    print("Columns validation: Passed")

    print("\nDevice distribution:")
    print(df["device_id"].value_counts())

    print("\nLabel distribution:")
    print(df["label"].value_counts())

    required_columns = [
        column for column in EXPECTED_COLUMNS
        if column not in ["avg_interval", "std_interval"]
    ]

    print("\n--- Validation Checks ---")

    print(
        "Missing required values:",
        df[required_columns].isna().sum().sum()
    )

    print(
        "Duplicate records:",
        df.duplicated().sum()
    )

    print(
        "Invalid device IDs:",
        (~df["device_id"].isin(DEVICE_IDS)).sum()
    )

    print(
        "Invalid labels:",
        (~df["label"].isin(VALID_LABELS)).sum()
    )

    start = pd.to_datetime(
        df["window_start"], utc=True, errors="coerce"
    )

    end = pd.to_datetime(
        df["window_end"], utc=True, errors="coerce"
    )

    duration = (end - start).dt.total_seconds()

    print(
        "Invalid time windows:",
        (duration != WINDOW_SECONDS).sum()
    )

    print(
        "Invalid message rates:",
        (
            (df["message_rate"] -
             df["message_count"] / WINDOW_SECONDS)
            .abs() > 0.000001
        ).sum()
    )

    numeric_columns = [
        "message_count",
        "message_rate",
        "avg_interval",
        "std_interval",
        "unauthorized_attempts"
    ]

    print(
        "Negative values:",
        (df[numeric_columns] < 0).sum().sum()
    )

    print(
        "Infinite values:",
        df[numeric_columns]
        .isin([np.inf, -np.inf]).sum().sum()
    )

    print(
        "Invalid integer counts:",
        (
            (df["message_count"] % 1 != 0) |
            (df["unauthorized_attempts"] % 1 != 0)
        ).sum()
    )

    invalid_nulls = (
        (
            (df["message_count"] < 2) &
            (
                df["avg_interval"].notna() |
                df["std_interval"].notna()
            )
        ) |
        (
            (df["message_count"] >= 2) &
            (
                df["avg_interval"].isna() |
                df["std_interval"].isna()
            )
        )
    )

    print(
        "Invalid interval null values:",
        invalid_nulls.sum()
    )

    print(
        "Invalid interval duration:",
        (
            df["avg_interval"] *
            (df["message_count"] - 1)
            > WINDOW_SECONDS + 0.000001
        ).sum()
    )

    print(
        "Conflicting window records:",
        df.duplicated(
            subset=[
                "device_id",
                "window_start",
                "window_end",
                "run_id"
            ],
            keep=False
        ).sum()
    )

    print("\n--- Expected Missing Values ---")

    print(
        "Records with zero messages:",
        (df["message_count"] == 0).sum()
    )

    print(
        "Records with one message:",
        (df["message_count"] == 1).sum()
    )

    print(
        "Null avg_interval:",
        df["avg_interval"].isna().sum()
    )

    print(
        "Null std_interval:",
        df["std_interval"].isna().sum()
    )


if __name__ == "__main__":
    train = pd.read_csv(
        DATA_DIR / "train_data.csv",
        dtype={"device_id": str}
    )

    test = pd.read_csv(
        DATA_DIR / "test_data.csv",
        dtype={"device_id": str}
    )

    validate_dataset(train, "Training")
    validate_dataset(test, "Testing")

    overlap = set(train["run_id"]) & set(test["run_id"])

    print("\nOverlapping runs:", len(overlap))