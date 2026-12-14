import os, subprocess
def main():
    key = os.environ.get("RELAY_KEY")
    subprocess.run(["ssh", "device"])
if __name__ == "__main__":
    main()
