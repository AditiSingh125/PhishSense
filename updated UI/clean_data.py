import os
import pandas as pd
import matplotlib
matplotlib.use("Agg")          # save charts to files, no pop-up windows
import matplotlib.pyplot as plt
import seaborn as sns

# ---------- 1. Locate and load the data ----------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
candidates = [
    os.path.join(BASE_DIR, "phiusiil_dataset.csv"),
    os.path.join(BASE_DIR, "templates", "phiusiil_dataset.csv"),
]
DATA_PATH = next((p for p in candidates if os.path.exists(p)), None)
if DATA_PATH is None:
    raise FileNotFoundError("phiusiil_dataset.csv not found next to this script or in templates/")

df = pd.read_csv(DATA_PATH)
rows_before, cols_before = df.shape
print("=== 1. INSPECTION ===")
print("Rows, columns (before):", df.shape)

# ---------- 2. Missing values ----------
print("\n=== 2. MISSING VALUES ===")
missing = df.isnull().sum().sum()
print("Total missing values:", missing)
if missing > 0:
    num_cols = df.select_dtypes(include="number").columns
    df[num_cols] = df[num_cols].fillna(df[num_cols].median())
    df = df.dropna()

# ---------- 3. Duplicates ----------
print("\n=== 3. DUPLICATES ===")
dup_rows = df.duplicated().sum()
dup_urls = df["URL"].duplicated().sum()
print("Fully duplicate rows:", dup_rows)
print("Duplicate URLs:", dup_urls)
df = df.drop_duplicates()
df = df.drop_duplicates(subset="URL")
print("Rows after removing duplicates:", len(df))
dup_urls_after = df["URL"].duplicated().sum()

# ---------- 4. Invalid values ----------
print("\n=== 4. INVALID VALUES ===")
num_df = df.select_dtypes(include="number")
negative_cells = (num_df < 0).sum().sum()
print("Negative values in numeric columns:", negative_cells)

# ---------- 5. Label check and class balance ----------
print("\n=== 5. LABEL AND CLASS BALANCE ===")
print("Label meaning: 1 = Legitimate, 0 = Phishing")
df["label_name"] = df["label"].apply(lambda x: "Legitimate" if x == 1 else "Phishing")
counts = df["label_name"].value_counts()
percent = df["label_name"].value_counts(normalize=True) * 100
print(counts)
print(percent.round(1))

plt.figure(figsize=(6, 4))
counts.sort_index().plot(kind="bar", color=["green", "red"])   # Legitimate, Phishing
plt.ylabel("Number of websites")
plt.title("Class Balance: Phishing vs Legitimate")
plt.xticks(rotation=0)
plt.tight_layout()
plt.savefig(os.path.join(BASE_DIR, "class_balance.png"), dpi=150)
plt.close()

# ---------- 6. Drop text columns the model cannot use ----------
print("\n=== 6. DROPPING TEXT COLUMNS ===")
text_cols = ["URL", "Domain", "Title", "TLD", "label_name"]
df = df.drop(columns=text_cols, errors="ignore")
leftover_text = df.select_dtypes(exclude="number").columns.tolist()
print("Non-numeric columns left:", leftover_text)

# ---------- 7. Correlation check (leakage) ----------
print("\n=== 7. CORRELATION WITH LABEL (top 10) ===")
corr = df.corr(numeric_only=True)["label"].drop("label").sort_values(key=abs, ascending=False)
print(corr.head(10).round(3))

plt.figure(figsize=(14, 11))
sns.heatmap(df.corr(numeric_only=True), cmap="coolwarm", center=0)
plt.title("Correlation Heatmap")
plt.tight_layout()
plt.savefig(os.path.join(BASE_DIR, "correlation_heatmap.png"), dpi=150)
plt.close()

# ---------- 8. Save the cleaned data ----------
out_path = os.path.join(BASE_DIR, "cleaned_dataset.csv")
df.to_csv(out_path, index=False)

# ---------- 9. Before vs after summary ----------
print("\n=== BEFORE vs AFTER ===")
summary = pd.DataFrame({
    "Before": [rows_before, cols_before, missing, dup_urls],
    "After":  [df.shape[0], df.shape[1], df.isnull().sum().sum(), dup_urls_after],
}, index=["Rows", "Columns", "Missing values", "Duplicates (URL)"])
print(summary)
print("\nSaved:", out_path)
