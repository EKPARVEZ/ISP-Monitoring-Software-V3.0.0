import os, sys, tempfile, shutil
TMP = tempfile.mkdtemp(prefix="ispmon-test-")
os.environ["ISPMON_CONFIG"] = os.path.join(TMP, "config.json")
os.environ["ISPMON_DB"] = os.path.join(TMP, "history.db")
os.environ["ISPMON_NO_WORKERS"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
