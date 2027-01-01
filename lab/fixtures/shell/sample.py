"""Static analysis fixture. Never execute this file."""

import subprocess

def run_command(value):
    return subprocess.run(value, shell=True)
