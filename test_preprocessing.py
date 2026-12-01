import pandas as pd

from preprocess_data import (
    load_data,
    convert_data_types,
    handle_missing_values,
    handle_duplicates,
    handle_invalid_values
)

# Load valid records
sample = load_data("train_data.csv").head(10)

# Missing device ID
missing = sample.iloc[[0]].copy()
missing["device_id"] = None

# Duplicate record
duplicate = sample.iloc[[1]].copy()

# Negative message count
negative = sample.iloc[[2]].copy()
negative["message_count"] = -5
negative["run_id"] = "invalid_negative"

# Incorrect message rate
wrong_rate = sample.iloc[[3]].copy()
wrong_rate["message_rate"] = 999.0
wrong_rate["run_id"] = "invalid_rate"

# Unknown device ID
unknown = sample.iloc[[4]].copy()
unknown["device_id"] = "unknown-device"
unknown["run_id"] = "invalid_device"

# Valid record with zero messages
zero = sample.iloc[[0]].copy()
zero["message_count"] = 0
zero["message_rate"] = 0.0
zero["avg_interval"] = float("nan")
zero["std_interval"] = float("nan")
zero["run_id"] = "valid_zero"

# Valid record with one message
single = sample.iloc[[1]].copy()
single["message_count"] = 1
single["message_rate"] = 0.1
single["avg_interval"] = float("nan")
single["std_interval"] = float("nan")
single["run_id"] = "valid_single"

# Invalid missing intervals
invalid_null = sample.iloc[[0]].copy()
invalid_null["message_count"] = 2
invalid_null["message_rate"] = 0.2
invalid_null["avg_interval"] = float("nan")
invalid_null["std_interval"] = float("nan")
invalid_null["run_id"] = "invalid_null"

# Combine test records
test_data = pd.concat(
    [
        sample, missing, duplicate,
        negative, wrong_rate, unknown,
        zero, single, invalid_null
    ],
    ignore_index=True
)

print("Records before preprocessing:", len(test_data))

# Apply preprocessing
test_data = convert_data_types(test_data)
test_data = handle_missing_values(test_data)
test_data = handle_duplicates(test_data)
test_data = handle_invalid_values(test_data)

print("Records after preprocessing:", len(test_data))

# Verify results
assert len(test_data) == 12
assert "valid_zero" in test_data["run_id"].values
assert "valid_single" in test_data["run_id"].values

assert not test_data["run_id"].str.startswith(
    "invalid_"
).any()

print("Zero-message record: Passed")
print("Single-message record: Passed")
print("Preprocessing test passed successfully")