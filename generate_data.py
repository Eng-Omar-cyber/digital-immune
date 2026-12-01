import json
from pathlib import Path
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

with open(
    BASE_DIR / "device_profiles.json",
    encoding="utf-8"
) as file:
    config = json.load(file)

WINDOW_SECONDS = config["window_seconds"]
DEVICE_PROFILES = config["devices"]
DEVICE_IDS = list(DEVICE_PROFILES.keys())
RANDOM_SEED = 42

rng = np.random.default_rng(RANDOM_SEED)

COLUMNS = [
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


def create_record(
    device_id, start_time, timestamps,
    unauthorized_attempts, label, run_id
):
    timestamps = np.sort(timestamps)
    message_count = len(timestamps)

    if message_count >= 2:
        intervals = np.diff(timestamps)
        avg_interval = float(np.mean(intervals))
        std_interval = float(np.std(intervals))
    else:
        avg_interval = None
        std_interval = None

    return {
        "device_id": device_id,
        "window_start": start_time.isoformat(),
        "window_end": (
            start_time + timedelta(seconds=WINDOW_SECONDS)
        ).isoformat(),
        "message_count": message_count,
        "message_rate": message_count / WINDOW_SECONDS,
        "avg_interval": avg_interval,
        "std_interval": std_interval,
        "unauthorized_attempts": unauthorized_attempts,
        "label": label,
        "run_id": run_id
    }


def generate_normal(
    device_id, start_time, run_id, elapsed, phase
):
    profile = DEVICE_PROFILES[device_id]
    interval = profile["publish_interval"]

    offset = (phase - elapsed) % interval

    timestamps = np.arange(
        offset, WINDOW_SECONDS, interval
    )

    extra_events = int(rng.integers(
        profile["min_extra_events"],
        profile["max_extra_events"] + 1
    ))

    extra_timestamps = rng.uniform(
        0, WINDOW_SECONDS, extra_events
    )

    timestamps = np.concatenate([
        timestamps, extra_timestamps
    ])

    return create_record(
        device_id, start_time, timestamps,
        0, "normal", run_id
    )


def generate_flooding(
    device_id, start_time, run_id, elapsed, phase
):
    message_count = int(rng.integers(200, 501))

    timestamps = rng.uniform(
        0, WINDOW_SECONDS, message_count
    )

    return create_record(
        device_id, start_time, timestamps,
        0, "flooding", run_id
    )


def generate_unauthorized(
    device_id, start_time, run_id, elapsed, phase
):
    record = generate_normal(
        device_id, start_time, run_id, elapsed, phase
    )

    record["unauthorized_attempts"] = int(
        rng.integers(1, 11)
    )

    record["label"] = "unauthorized_access"

    return record


def generate_anomaly(
    device_id, start_time, run_id, elapsed, phase
):
    profile = DEVICE_PROFILES[device_id]

    expected_count = (
        WINDOW_SECONDS / profile["publish_interval"]
    )

    if rng.random() < 0.5:
        # Unexpected communication silence
        timestamps = np.array([])
    else:
        # Unusual communication burst
        message_count = int(rng.integers(
            int(np.ceil(expected_count)) + 4,
            int(np.ceil(expected_count)) + 11
        ))

        timestamps = rng.uniform(
            0, 2, message_count
        )

    return create_record(
        device_id, start_time, timestamps,
        0, "anomaly", run_id
    )


def generate_dataset(split, runs_per_scenario):
    records = []

    generators = {
        "normal": generate_normal,
        "flooding": generate_flooding,
        "unauthorized_access": generate_unauthorized,
        "anomaly": generate_anomaly
    }

    day = 1 if split == "train" else 2

    start_time = datetime(
        2026, 12, day, tzinfo=timezone.utc
    )

    for label, generator in generators.items():
        for run_number in range(runs_per_scenario):

            run_id = f"{split}_{label}_{run_number + 1}"

            phases = {
                device_id: float(rng.uniform(
                    0,
                    DEVICE_PROFILES[device_id]["publish_interval"]
                ))
                for device_id in DEVICE_IDS
            }

            for window in range(50):
                elapsed = window * WINDOW_SECONDS

                for device_id in DEVICE_IDS:
                    record = generator(
                        device_id,
                        start_time,
                        run_id,
                        elapsed,
                        phases[device_id]
                    )

                    records.append(record)

                start_time += timedelta(
                    seconds=WINDOW_SECONDS
                )

    return pd.DataFrame(records, columns=COLUMNS)


if __name__ == "__main__":
    train_data = generate_dataset("train", 5)
    test_data = generate_dataset("test", 2)

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    train_data.to_csv(
        DATA_DIR / "train_data.csv", index=False
    )

    test_data.to_csv(
        DATA_DIR / "test_data.csv", index=False
    )

    print("Number of devices:", len(DEVICE_IDS))
    print("Training records:", len(train_data))
    print("Testing records:", len(test_data))
    print("CSV files saved successfully")