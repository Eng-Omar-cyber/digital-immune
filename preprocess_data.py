from pathlib import Path
import pandas as pd
import numpy as np
import json

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

with open(
    BASE_DIR / "device_profiles.json",
    encoding="utf-8"
) as file:
    config = json.load(file)

WINDOW_SECONDS = config["window_seconds"]
DEVICE_IDS = list(config["devices"].keys())

def load_data(filename):
    return pd.read_csv(
        DATA_DIR / filename,
        dtype={"device_id": str}
    )


def convert_data_types(df):
    df = df.copy()

    text_columns = [
        "device_id",
        "label",
        "run_id"
    ]

    numeric_columns = [
        "message_count",
        "message_rate",
        "avg_interval",
        "std_interval",
        "unauthorized_attempts"
    ]

    for column in text_columns:
        df[column] = df[column].astype("string")

    for column in numeric_columns:
        df[column] = pd.to_numeric(
            df[column], errors="coerce"
        )

    for column in ["window_start", "window_end"]:
        df[column] = pd.to_datetime(
            df[column], utc=True, errors="coerce"
        )

    return df

def handle_missing_values(df):
    df = df.copy()

    required_columns = [
        "device_id",
        "window_start",
        "window_end",
        "message_count",
        "message_rate",
        "unauthorized_attempts",
        "label",
        "run_id"
    ]

    before = len(df)

    df = df.dropna(subset=required_columns)

    invalid_intervals = (
        (df["message_count"] >= 2) &
        (
            df["avg_interval"].isna() |
            df["std_interval"].isna()
        )
    )

    df = df.loc[~invalid_intervals].copy()

    print("Removed incomplete records:", before - len(df))

    return df

def handle_duplicates(df):
    df = df.copy()

    before = len(df)

    df = df.drop_duplicates()

    print("Removed duplicate records:", before - len(df))

    key_columns = [
        "device_id",
        "window_start",
        "window_end",
        "run_id"
    ]

    conflicts = df.duplicated(
        subset=key_columns,
        keep=False
    )

    print("Conflicting records:", conflicts.sum())

    if conflicts.any():
        raise ValueError("Conflicting records detected")

    return df

def handle_invalid_values(df):
    df = df.copy()

    before = len(df)

    duration = (
        df["window_end"] - df["window_start"]
    ).dt.total_seconds()

    numeric_columns = [
        "message_count",
        "message_rate",
        "avg_interval",
        "std_interval",
        "unauthorized_attempts"
    ]

    invalid = (
        (duration != WINDOW_SECONDS) |
        (df[numeric_columns] < 0).any(axis=1) |
        df[numeric_columns].isin([np.inf, -np.inf]).any(axis=1) |
        (df["message_count"] % 1 != 0) |
        (df["unauthorized_attempts"] % 1 != 0) |
        (
            (df["message_rate"] -
            df["message_count"] / WINDOW_SECONDS).abs() > 0.000001
        ) |
        (
            df["avg_interval"] *
            (df["message_count"] - 1) > WINDOW_SECONDS + 0.000001
        ) |
        (
            (df["message_count"] < 2) &
            (
                df["avg_interval"].notna() |
                df["std_interval"].notna()
            )
        ) |
        (~df["device_id"].isin(DEVICE_IDS)) |        (~df["label"].isin([
            "normal",
            "flooding",
            "unauthorized_access",
            "anomaly"
        ]))
    )

    df = df.loc[~invalid].copy()

    df["message_count"] = df["message_count"].astype(int)
    df["unauthorized_attempts"] = df["unauthorized_attempts"].astype(int)

    print("Removed invalid records:", before - len(df))

    return df

def save_processed_data(df, filename):
    output_path = DATA_DIR / filename

    df.to_csv(output_path, index=False)

    print(f"Saved: {filename}")
    print(f"Total records: {len(df)}")


if __name__ == "__main__":
    train_data = load_data("train_data.csv")
    test_data = load_data("test_data.csv")

    print("Training data:", train_data.shape)
    print("Testing data:", test_data.shape)
    print("Data loaded successfully")

    train_data = convert_data_types(train_data)
    test_data = convert_data_types(test_data)

    print("\nTraining data types:")
    print(train_data.dtypes)

    print("\nTesting data types:")
    print(test_data.dtypes)

    print("\nTraining missing values handling:")
    train_data = handle_missing_values(train_data)

    print("\nTesting missing values handling:")
    test_data = handle_missing_values(test_data)

    print("\nTraining duplicates handling:")
    train_data = handle_duplicates(train_data)

    print("\nTesting duplicates handling:")
    test_data = handle_duplicates(test_data)

    print("\nTraining invalid values handling:")
    train_data = handle_invalid_values(train_data)

    print("\nTesting invalid values handling:")
    test_data = handle_invalid_values(test_data)

    print("\nSaving processed datasets:")

    save_processed_data(
        train_data, "train_processed.csv"
    )

    save_processed_data(
        test_data, "test_processed.csv"
    )