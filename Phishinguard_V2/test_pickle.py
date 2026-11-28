import pickle
import sys
import sklearn.ensemble._gb as gb

class CustomUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if name == 'BinomialDeviance':
            return getattr(gb, 'HalfBinomialLoss', object)
        if module == 'sklearn.ensemble._gb_losses':
            module = 'sklearn.ensemble._gb'
        return super().find_class(module, name)

try:
    gbc = CustomUnpickler(open('pickle/model.pkl', 'rb')).load()
    print(gbc)
except Exception as e:
    print("Error:", e)
