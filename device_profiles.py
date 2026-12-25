# MT-1: exact approved values, independent of device names.
PROFILES = {
    "temperature": (5, 0, 20),
    "humidity": (7, 0, 20),
    "motion": (4, 0, 30),
    "door_lock": (10, 1, 20),
    "camera": (10, 2, 30),
}
# Known five historical demo devices only; never infer from arbitrary names.
LEGACY_DEMO_TYPES = {
    "sensor-01": "temperature",
    "sensor-02": "humidity",
    "sensor-03": "motion",
    "door-lock-01": "door_lock",
    "camera-01": "camera",
}
