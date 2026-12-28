def load(path):
    with open(path) as handle:
        return eval(handle.read(), {"__builtins__": None}, {})
