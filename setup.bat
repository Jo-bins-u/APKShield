@echo off
REM Fake APK Detector - Windows Setup Script

echo ================================================
echo Fake APK Detector - Setup Script (Windows)
echo ================================================
echo.

REM Check Python
echo Checking Python installation...
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Error: Python is not installed
    echo Please install Python 3.8 or higher from python.org
    pause
    exit /b 1
)
echo Python found
echo.

REM Check Docker
echo Checking Docker installation...
docker --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Warning: Docker is not installed
    echo You'll need Docker to run MobSF
    echo Install from: https://docs.docker.com/desktop/install/windows-install/
    echo.
    set /p continue="Continue without Docker? (y/n): "
    if /i not "%continue%"=="y" exit /b 1
) else (
    echo Docker found
)
echo.

REM Create virtual environment
echo Creating Python virtual environment...
python -m venv venv
if %errorlevel% neq 0 (
    echo Error: Failed to create virtual environment
    pause
    exit /b 1
)
echo Virtual environment created
echo.

REM Activate virtual environment
echo Activating virtual environment...
call venv\Scripts\activate.bat
echo Virtual environment activated
echo.

REM Install dependencies
echo Installing Python dependencies...
python -m pip install --upgrade pip
pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo Error: Failed to install dependencies
    pause
    exit /b 1
)
echo Dependencies installed successfully
echo.

REM Create uploads directory
echo Creating uploads directory...
if not exist uploads mkdir uploads
echo Uploads directory created
echo.

echo ================================================
echo Setup Complete!
echo ================================================
echo.
echo Next steps:
echo.
echo 1. Start MobSF (if not running):
echo    docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest
echo.
echo 2. Get your MobSF API key:
echo    - Open http://127.0.0.1:8000 in your browser
echo    - Navigate to 'API Docs'
echo    - Copy your API key
echo    - Update API_KEY in app.py
echo.
echo 3. Start the application:
echo    python app.py
echo.
echo 4. Open your browser:
echo    http://127.0.0.1:5000
echo.
echo ================================================
echo.
pause
