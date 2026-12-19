import os

REPORT_DIR = "/srv/reports"



def report_path(name):
    return os.path.join(REPORT_DIR, name)
