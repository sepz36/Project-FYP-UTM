from feature import FeatureExtraction
import numpy as np
from app import gbc

print("Loading feature extraction...")
try:
    obj = FeatureExtraction('http://google.com')
    features = obj.getFeaturesList()
    print("Features extracted:", len(features))
    
    x = np.array(features).reshape(1,30)
    print("Making prediction...")
    res = gbc.predict_proba(x)
    print("Prediction:", res)
except Exception as e:
    import traceback
    traceback.print_exc()
