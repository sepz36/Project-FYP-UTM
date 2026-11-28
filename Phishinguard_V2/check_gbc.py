"""Skrip semakan: pastikan model GBC dimuat dan uji ketepatannya pada phishing.csv."""
import os
import numpy as np
import pandas as pd
import scanner

gbc = scanner.gbc
print("Model dimuat:", gbc is not None, "|", type(gbc).__name__)
if gbc is None:
    raise SystemExit(1)

print("Bilangan ciri dijangka model:", getattr(gbc, "n_features_in_", "?"))

df = pd.read_csv(os.path.join(os.path.dirname(__file__), "phishing.csv"))
print("Dataset:", df.shape, "| Lajur:", list(df.columns)[:3], "...", list(df.columns)[-2:])
X = df.drop(columns=[c for c in ["Index", "class"] if c in df.columns]).values
y = df["class"].values
pred = gbc.predict(X)
print("Ketepatan pada phishing.csv: %.2f%%" % (100 * (pred == y).mean()))
print("Taburan label:", dict(zip(*np.unique(y, return_counts=True))))

for url in ["https://www.google.com", "http://paypal-login-verify.xyz/secure/update"]:
    try:
        print(url, "->", scanner.scan_url(url))
    except Exception as e:
        print(url, "-> ERROR", e)
