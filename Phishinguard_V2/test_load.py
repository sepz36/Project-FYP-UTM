import pickle
import sys
import importlib

class DummyBinomialDeviance:
    def __call__(self, *args, **kwargs):
        pass

class SklearnUnpickler(pickle.Unpickler):
    """Custom unpickler that handles sklearn module migration"""
    def find_class(self, module, name):
        if module == 'sklearn.ensemble._gb_losses':
            if name == 'BinomialDeviance':
                return DummyBinomialDeviance
            try:
                import sklearn.ensemble._gb as new_gb
                if hasattr(new_gb, name):
                    return getattr(new_gb, name)
            except ImportError:
                pass
            try:
                import sklearn.ensemble as ensemble
                if hasattr(ensemble, name):
                    return getattr(ensemble, name)
            except ImportError:
                pass
        return super().find_class(module, name)

try:
    with open("pickle/model.pkl", "rb") as file:
        gbc = SklearnUnpickler(file).load()
    print("Successfully loaded model!")
    
    # Patch missing attributes for compatibility with scikit-learn 1.3+
    if hasattr(gbc, 'estimators_'):
        for i in range(gbc.estimators_.shape[0]):
            for j in range(gbc.estimators_.shape[1]):
                estimator = gbc.estimators_[i, j]
                if not hasattr(estimator, 'monotonic_cst'):
                    estimator.monotonic_cst = None
                
    import numpy as np
    x = np.zeros((1, 30))
    print(gbc.predict_proba(x))
except Exception as e:
    import traceback
    traceback.print_exc()
