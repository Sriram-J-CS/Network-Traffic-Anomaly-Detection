import sys
import subprocess

print("========================================================")
print("   NetSentinel AI - Environment & Diagnostics Check")
print("========================================================")
print(f"Python Version: {sys.version}\n")

required_packages = [
    "PyQt6",
    "scipy",
    "scikit-learn",
    "pandas",
    "numpy",
    "matplotlib",
    "joblib",
    "scapy"
]

missing = []

for pkg in required_packages:
    try:
        if pkg == "scikit-learn":
            __import__("sklearn")
        else:
            __import__(pkg)
        print(f"  [OK] {pkg} is installed.")
    except ImportError:
        print(f"  [MISSING] {pkg} is NOT installed!")
        missing.append(pkg)

if missing:
    print("\n--------------------------------------------------------")
    print(f"Attempting automatic installation of missing packages: {', '.join(missing)}")
    print("--------------------------------------------------------\n")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install"] + missing)
        print("\nAll missing packages installed successfully!")
    except Exception as e:
        print(f"\nFailed to auto-install missing packages: {e}")
        print("Please run manually: pip install -r requirements.txt")
        sys.exit(1)

print("\n--------------------------------------------------------")
print("Environment diagnostic test PASSED successfully!")
print("Starting NetSentinel AI application...")
print("--------------------------------------------------------\n")

import main
main.main()
