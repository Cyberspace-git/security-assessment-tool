@echo off
REM Script to set up and push to GitHub repository
REM Replace REPO_NAME with your desired repository name

echo ============================================
echo GitHub Repository Setup
echo ============================================
echo.

REM Check if git is installed
git --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Git is not installed or not in PATH
    echo Please install Git from https://git-scm.com/
    pause
    exit /b 1
)

echo Step 1: Initializing Git repository...
if exist .git (
    echo Git repository already initialized.
) else (
    git init
    echo Git repository initialized.
)

echo.
echo Step 2: Adding files to Git...
git add .

echo.
echo Step 3: Creating initial commit...
git commit -m "Initial commit: Security Assessment Tool v1.0.1"

echo.
echo ============================================
echo Next Steps:
echo ============================================
echo.
echo 1. Go to https://github.com/cyberspace-git
echo 2. Click "New repository"
echo 3. Repository name: security-assessment-tool (or your preferred name)
echo 4. Description: Windows-based security assessment tool for information gathering, scanning, enumeration, vulnerability assessment, threat assessment, and risk analysis
echo 5. Choose Public or Private
echo 6. DO NOT initialize with README, .gitignore, or license (we already have these)
echo 7. Click "Create repository"
echo.
echo Then run the following commands (replace REPO_NAME with your actual repo name):
echo.
echo   git remote add origin https://github.com/cyberspace-git/REPO_NAME.git
echo   git branch -M main
echo   git push -u origin main
echo.
echo Or use SSH if you have SSH keys set up:
echo   git remote add origin git@github.com:cyberspace-git/REPO_NAME.git
echo   git branch -M main
echo   git push -u origin main
echo.
pause

