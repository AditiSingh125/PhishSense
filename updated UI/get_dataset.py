from ucimlrepo import fetch_ucirepo
import pandas as pd

phiusiil = fetch_ucirepo(id=967)

X = phiusiil.data.features
y = phiusiil.data.targets

# Combine features and labels into one dataframe
df = pd.concat([X, y], axis=1)

# Save it as a CSV in your project folder
df.to_csv("phiusiil_dataset.csv", index=False)

print("Saved! Shape:", df.shape)
