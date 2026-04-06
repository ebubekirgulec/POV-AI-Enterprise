@echo off
color 0a

echo ========================================================
echo POV AI ENTERPRISE - AI TRAINING SETUP
echo ========================================================
echo.
echo This script will install the heavy ML dependencies 
echo (PyTorch, Transformers, Datasets) inside the backend venv.
echo This is only required if you want to fine-tune your own models.
echo.
pause

cd backend
if not exist venv\Scripts\activate.bat (
    echo [!] Virtual environment not found in backend directory. Please run the scanner normally first to create it.
    pause
    exit /b
)

call venv\Scripts\activate.bat

echo [*] Installing PyTorch, Transformers, and Datasets...
pip install -r ..\requirements_ai.txt

echo.
echo [*] Dependencies installed successfully!
echo [*] You can now run the training script:
echo    python ai_core\train_model.py
echo.
pause
