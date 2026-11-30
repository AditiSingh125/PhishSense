import pandas as pd

df = pd.read_csv("phiusiil_dataset.csv")

print("Shape:", df.shape)
print("\nColumns:", df.columns.tolist())
print("\nFirst 5 rows:")
print(df.head())
print("\nLabel balance:")
print(df["label"].value_counts())
