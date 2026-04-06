import os
import subprocess
import sys

def main():
    print("="*60)
    print("AI VULNERABILITY SCANNER - BACKEND SERVER STARTUP")
    print("="*60)
    
    backend_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "backend")
    os.chdir(backend_dir)
    
    # Path to Python in the virtual environment
    venv_python = os.path.join("venv", "Scripts", "python.exe")
    
    if not os.path.exists(venv_python):
        print("[!] ERROR: Virtual environment not found. Please run 'python -m venv venv' inside backend folder.")
        input("Press Enter to exit...")
        return
        
    print("[*] Starting FastAPI Backend on 0.0.0.0:8080...")
    print("[*] This window will stay open to show any errors (if the server crashes).")
    print("="*60)
    
    try:
        # We use python -m uvicorn instead of uvicorn directly to ensure it uses the venv
        # Binding to 0.0.0.0 fixes IPv4/IPv6 resolution issues causing "Failed to fetch"
        subprocess.run([venv_python, "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8080", "--reload"], check=True)
    except subprocess.CalledProcessError as e:
        print("\n" + "="*60)
        print(f"[!] SERVER CRASHED WITH ERROR CODE: {e.returncode}")
        print("="*60)
        input("Press Enter to exit...")
    except KeyboardInterrupt:
        print("\n[*] Server stopped by user.")

if __name__ == "__main__":
    main()
