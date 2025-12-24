#!/bin/bash
# Script to set up and push to GitHub repository
# Replace REPO_NAME with your desired repository name

echo "============================================"
echo "GitHub Repository Setup"
echo "============================================"
echo ""

# Check if git is installed
if ! command -v git &> /dev/null; then
    echo "ERROR: Git is not installed"
    echo "Please install Git from https://git-scm.com/"
    exit 1
fi

echo "Step 1: Initializing Git repository..."
if [ -d .git ]; then
    echo "Git repository already initialized."
else
    git init
    echo "Git repository initialized."
fi

echo ""
echo "Step 2: Adding files to Git..."
git add .

echo ""
echo "Step 3: Creating initial commit..."
git commit -m "Initial commit: Security Assessment Tool v1.0.1"

echo ""
echo "============================================"
echo "Next Steps:"
echo "============================================"
echo ""
echo "1. Go to https://github.com/cyberspace-git"
echo "2. Click 'New repository'"
echo "3. Repository name: security-assessment-tool (or your preferred name)"
echo "4. Description: Windows-based security assessment tool for information gathering, scanning, enumeration, vulnerability assessment, threat assessment, and risk analysis"
echo "5. Choose Public or Private"
echo "6. DO NOT initialize with README, .gitignore, or license (we already have these)"
echo "7. Click 'Create repository'"
echo ""
echo "Then run the following commands (replace REPO_NAME with your actual repo name):"
echo ""
echo "  git remote add origin https://github.com/cyberspace-git/REPO_NAME.git"
echo "  git branch -M main"
echo "  git push -u origin main"
echo ""
echo "Or use SSH if you have SSH keys set up:"
echo "  git remote add origin git@github.com:cyberspace-git/REPO_NAME.git"
echo "  git branch -M main"
echo "  git push -u origin main"
echo ""

