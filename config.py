import os

BJORN_DATA_DIR = os.environ.get("BJORN_DATA_DIR", "/home/bjorn/Bjorn/data")
PORT = int(os.environ.get("PORT", 5000))
HOST = os.environ.get("HOST", "0.0.0.0")
