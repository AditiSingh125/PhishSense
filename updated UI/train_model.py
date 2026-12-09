import os

import pandas as pd
import xgboost as xgb
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit

from features import extract_features, get_host

# ==============================
# PATHS
# ==============================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(BASE_DIR, "phiusiil_dataset.csv")
EXTRA_LEGIT_PATH = os.path.join(BASE_DIR, "extra_legit.csv")   # optional
MODEL_DIR = os.path.join(BASE_DIR, "model")
MODEL_PATH = os.path.join(MODEL_DIR, "phishsense_xgb.json")    # the file app.py loads

os.makedirs(MODEL_DIR, exist_ok=True)

EXTRA_WEIGHT = 5.0   # how much more your own legitimate URLs count

# ==============================
# LOAD DATASET
# ==============================

print("Loading dataset...")
df = pd.read_csv(DATA_PATH)
df = df.drop_duplicates(subset="URL")
print("Rows:", len(df))

# Dataset: 1 = Legitimate, 0 = Phishing
# Model:   0 = Legitimate, 1 = Phishing
y = (df["label"] == 0).astype(int)
groups = df["Domain"].astype(str)

print("Extracting features from URLs (this can take a minute)...")
X = pd.DataFrame([extract_features(u) for u in df["URL"]]).astype(float)
print("Features used:", X.shape[1])

# ==============================
# SPLIT BY DOMAIN (no domain appears in two sets)
# ==============================

gss = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=42)
train_idx, temp_idx = next(gss.split(X, y, groups))

X_train, y_train = X.iloc[train_idx], y.iloc[train_idx]
X_temp, y_temp = X.iloc[temp_idx], y.iloc[temp_idx]
g_temp = groups.iloc[temp_idx]

gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=42)
val_idx, test_idx = next(gss2.split(X_temp, y_temp, g_temp))

X_val, y_val = X_temp.iloc[val_idx], y_temp.iloc[val_idx]
X_test, y_test = X_temp.iloc[test_idx], y_temp.iloc[test_idx]

w_train = pd.Series(1.0, index=X_train.index)

# ==============================
# OPTIONAL: YOUR OWN LEGITIMATE URLS (college sites etc.)
# CSV with one column named URL. Always added to TRAIN only.
# ==============================

if os.path.exists(EXTRA_LEGIT_PATH):
    extra = pd.read_csv(EXTRA_LEGIT_PATH)
    extra = extra.drop_duplicates(subset="URL")
    X_extra = pd.DataFrame([extract_features(u) for u in extra["URL"]]).astype(float)
    X_extra = X_extra[X_train.columns]
    y_extra = pd.Series(0, index=X_extra.index)          # 0 = Legitimate
    w_extra = pd.Series(EXTRA_WEIGHT, index=X_extra.index)

    X_train = pd.concat([X_train.reset_index(drop=True), X_extra], ignore_index=True)
    y_train = pd.concat([y_train.reset_index(drop=True), y_extra], ignore_index=True)
    w_train = pd.concat([w_train.reset_index(drop=True), w_extra], ignore_index=True)
    print("Added extra legitimate URLs:", len(extra))
else:
    print("No extra_legit.csv found, training on the dataset only.")

print("Train / Val / Test:", len(X_train), len(X_val), len(X_test))

# ==============================
# CLASS IMBALANCE
# ==============================

negative_count = (y_train == 0).sum()
positive_count = (y_train == 1).sum()
scale_weight = negative_count / max(positive_count, 1)

# ==============================
# TRAIN
# ==============================

print("Training XGBoost model...")

model = xgb.XGBClassifier(
    n_estimators=1000,
    learning_rate=0.05,
    max_depth=5,
    min_child_weight=1,
    subsample=0.8,
    colsample_bytree=0.8,
    scale_pos_weight=scale_weight,
    objective="binary:logistic",
    eval_metric="logloss",
    early_stopping_rounds=50,
    random_state=42,
    n_jobs=-1,
)

model.fit(
    X_train, y_train,
    sample_weight=w_train,
    eval_set=[(X_val, y_val)],
    verbose=100,
)

# ==============================
# EVALUATE
# ==============================

print("\nEvaluating model on unseen domains...")

y_pred = model.predict(X_test)

print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))
print("Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# ==============================
# SAVE
# ==============================

model.save_model(MODEL_PATH)
print("\nModel saved:", MODEL_PATH)

# ==============================
# QUICK CHECK ON YOUR OWN URLS
# ==============================

CHECK_URLS = [
    "https://gnindia.dronacharya.info/",     # <- put your college domain here
    "https://www.google.com",
    "http://secure-login-verify-account.xyz",
]

print("\nRisk scores (percent phishing):")
for u in CHECK_URLS:
    row = pd.DataFrame([extract_features(u)])[X_train.columns].astype(float)
    risk = model.predict_proba(row)[0][1] * 100
    print(f"{get_host(u):45s} {risk:5.1f}%")
