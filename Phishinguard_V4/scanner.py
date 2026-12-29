import numpy as np
import pickle
import sqlite3
import os
import re
from feature import FeatureExtraction

DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database.db')

# Had peratus phishing (model ML) untuk URL dimasukkan ke Blacklist secara automatik.
# Keputusan di bawah had ini masih disekat, tetapi tidak disimpan kekal dalam Blacklist.
AUTO_BLACKLIST_MIN = 90


def should_auto_blacklist(blocked, match_type, unsafe_percentage):
    """Hanya URL yang disahkan phishing oleh model ML dengan keyakinan tinggi (dan data
    lengkap) dimasukkan ke Blacklist secara automatik. Padanan Keyword tidak perlu disimpan
    (peraturan keyword sendiri sudah menyekatnya), dan keputusan 'Unverified' (laman tidak
    dapat dihubungi) bukan bukti phishing."""
    return (blocked and match_type == "ML" and unsafe_percentage is not None
            and unsafe_percentage >= AUTO_BLACKLIST_MIN)

class SklearnUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if module == 'sklearn.ensemble._gb_losses':
            try:
                import sklearn.ensemble._gb as new_gb
                if name == 'BinomialDeviance':
                    return getattr(new_gb, 'HalfBinomialLoss')
                if name == 'MultinomialDeviance':
                    return getattr(new_gb, 'HalfMultinomialLoss')
                if hasattr(new_gb, name):
                    return getattr(new_gb, name)
            except Exception:
                pass
            module = 'sklearn.ensemble._gb'
        return super().find_class(module, name)

def load_model():
    try:
        model_path = os.path.join(os.path.dirname(__file__), "pickle", "model.pkl")
        if not os.path.exists(model_path):
             model_path = os.path.join(os.path.dirname(__file__), "model.pkl")
             
        with open(model_path, "rb") as file:
            gbc = SklearnUnpickler(file).load()
        
        if hasattr(gbc, 'estimators_'):
            import numpy as np
            for est in np.ravel(gbc.estimators_):
                if not hasattr(est, 'monotonic_cst'):
                    setattr(est, 'monotonic_cst', None)
                if not hasattr(est, '_fit_X_has_missing'):
                    setattr(est, '_fit_X_has_missing', False)
            
            try:
                from sklearn.ensemble._gb import HalfBinomialLoss
                gbc._loss = HalfBinomialLoss()
                gbc.loss_ = HalfBinomialLoss()
            except ImportError:
                pass
        return gbc
    except Exception as e:
        print(f"Warning: Could not load model: {e}")
        return None

# Global model instance
gbc = load_model()

def normalize_url(url):
    """Tambah skema 'https://' jika pengguna tidak menaipnya (cth. 'www.ppj.gov.my').
    Tanpa skema, urlparse() tidak dapat mengenal pasti domain, jadi requests/whois gagal
    dan hampir semua ciri menjadi -1 -> model tersalah klasifikasi sebagai phishing."""
    url = url.strip()
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', url):
        url = 'https://' + url
    return url

def scan_url(url):
    """Imbas URL. Pulangkan (blocked, prediction_label, match_type)."""
    blocked, prediction_label, match_type, _ = scan_url_detailed(url)
    return blocked, prediction_label, match_type

def scan_url_detailed(url):
    """Sama seperti scan_url, tetapi turut memulangkan peratus phishing (unsafe_percentage)
    daripada model ML (0-100). Bagi padanan Blacklist/Keyword, atau jika model gagal, nilainya None."""
    blocked = False
    match_type = "ML"
    prediction_label = ""
    unsafe_percentage = None
    raw_url = url.strip()
    url = normalize_url(raw_url)
    url_lower = url.lower()
    # Blacklist mungkin menyimpan URL dengan atau tanpa skema
    no_scheme = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', '', url)

    # 1. Check Blacklist
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM Blacklist WHERE url IN (?, ?, ?)", (raw_url, url, no_scheme))
    if cursor.fetchone():
        blocked = True
        prediction_label = "Website is BLACKLISTED. High risk detected."
        match_type = "Blacklist"
    else:
        # 2. Check Keywords
        cursor.execute("SELECT word FROM Keywords")
        keywords = [row[0] for row in cursor.fetchall()]
        for word in keywords:
            if word in url_lower:
                blocked = True
                prediction_label = f"Website contains suspicious keyword '{word}'. High risk detected."
                match_type = "Keyword"
                break
        
        if not blocked:
            # 3. Fallback to ML Model
            if gbc is None:
                prediction_label = "Detection engine error. Proceed with caution."
                blocked = False
            else:
                try:
                    obj = FeatureExtraction(url)
                    # Laman tidak dapat dihubungi: ciri-ciri jadi -1 kerana tiada data, bukan
                    # kerana phishing. Jangan beri keputusan phishing berdasarkan data kosong.
                    if hasattr(obj, 'is_reachable') and not obj.is_reachable():
                        conn.close()
                        return (False,
                                "Website could not be reached, so it cannot be verified. Proceed with caution.",
                                "Unverified", None)
                    x = np.array(obj.getFeaturesList()).reshape(1,30)
                    y_pro_non_phishing = gbc.predict_proba(x)[0,1]
                    percentage = round(y_pro_non_phishing * 100)
                    unsafe_percentage = 100 - percentage

                    if 0 <= percentage < 50:
                        percentage = 100 - percentage
                        prediction_label = f"Website is {percentage:.2f}% unsafe to use..."
                        blocked = True
                    else:
                        prediction_label = f"Website is {percentage:.2f}% safe to use..."
                        blocked = False
                except Exception as e:
                    print(f"Prediction error: {e}")
                    prediction_label = "Detection engine error. Proceed with caution."
                    blocked = False

    conn.close()
    return blocked, prediction_label, match_type, unsafe_percentage
