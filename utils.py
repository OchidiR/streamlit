import pickle
import os
import pandas as pd
import json
import hashlib

MODEL_PATH = "threat_model.pkl"
USER_DB = "users.json"

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def register_user(username, password):
    if not os.path.exists(USER_DB):
        with open(USER_DB, "w") as f:
            json.dump({}, f)

    with open(USER_DB, "r") as f:
        users = json.load(f)

    if username in users:
        return False  # user already exists

    users[username] = hash_password(password)
    with open(USER_DB, "w") as f:
        json.dump(users, f)
    return True

def authenticate_user(username, password):
    if not os.path.exists(USER_DB):
        return False
    with open(USER_DB, "r") as f:
        users = json.load(f)
    return users.get(username) == hash_password(password)

def load_model():
    with open(MODEL_PATH, "rb") as f:
        return pickle.load(f)

def detect_threats(devices):
    model = load_model()
    df = pd.DataFrame(devices)
    try:
        df = df[["packet_length", "src_port", "dst_port"]]
        predictions = model.predict(df)
    except Exception as e:
        predictions = ["Unknown"] * len(devices)

    for i, pred in enumerate(predictions):
        devices[i]["Threat"] = "Detected" if pred == 1 else "None"
        devices[i]["Threat_Type"] = "DoS" if pred == 1 else "-"
    return devices
