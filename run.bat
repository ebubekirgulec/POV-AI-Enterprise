@echo off
color 0b

echo ========================================================
echo POV AI ENTERPRISE - CLEAN STARTUP
echo ========================================================
echo.

echo [*] Terminating lingering Node/Python processes on port 3000 and 8080 to prevent conflicts...
echo [*] Terminating lingering Node/Python processes on port 3000 and 8080...
FOR /F "tokens=5" %%a in ('netstat -aon ^| findstr :3000') do (
    taskkill /F /PID %%a >nul 2>&1
)
FOR /F "tokens=5" %%a in ('netstat -aon ^| findstr :8080') do (
    taskkill /F /PID %%a >nul 2>&1
)

echo.
echo [*] Checking and installing missing dependencies...
echo.

echo [1/3] Updating Frontend Packages (JSZip, etc.)...
cd frontend
call npm install jszip --no-fund --no-audit
cd ..

echo [2/3] Updating Backend Packages (Multipart, etc.)...
cd backend
call venv\Scripts\python.exe -m pip install python-multipart
cd ..

echo.
echo [3/3] Launching Project Modules...
echo.

echo [+] Starting Next.js UI (Port 3000)...
cd frontend
start cmd /k "npm run dev"
cd ..

echo [+] Starting Enterprise AI Backend (Port 8080)...
start cmd /k "python start_backend.py"

echo.
echo All enterprise modules initialized perfectly.
echo Backend:   http://localhost:8080
echo Dashboard: http://localhost:3000
echo.
pause
