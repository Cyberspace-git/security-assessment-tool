# GitHub Repository Setup Guide

This guide will help you upload the Security Assessment Tool to your GitHub account (cyberspace-git).

## Prerequisites

1. Git installed on your system
   - Download from: https://git-scm.com/downloads
   - Verify installation: `git --version`

2. GitHub account: cyberspace-git
   - Make sure you're logged in: https://github.com/login

## Quick Setup (Automated)

### Windows:
```bash
setup_github.bat
```

### Linux/Mac:
```bash
chmod +x setup_github.sh
./setup_github.sh
```

## Manual Setup Steps

### Step 1: Initialize Git Repository

Navigate to the project directory:
```bash
cd security_assessment_tool
```

Initialize Git (if not already initialized):
```bash
git init
```

### Step 2: Add All Files

```bash
git add .
```

### Step 3: Create Initial Commit

```bash
git commit -m "Initial commit: Security Assessment Tool v1.0.1"
```

### Step 4: Create Repository on GitHub

1. Go to https://github.com/new
2. **Repository name**: `security-assessment-tool` (or your preferred name)
3. **Description**: `Windows-based security assessment tool for information gathering, scanning, enumeration, vulnerability assessment, threat assessment, and risk analysis`
4. **Visibility**: Choose Public or Private
5. **Important**: DO NOT check any of these boxes:
   - ❌ Add a README file
   - ❌ Add .gitignore
   - ❌ Choose a license
   
   (We already have these files in the project)
6. Click **"Create repository"**

### Step 5: Connect Local Repository to GitHub

After creating the repository, GitHub will show you commands. Use these (replace `REPO_NAME` with your actual repository name):

**Using HTTPS:**
```bash
git remote add origin https://github.com/cyberspace-git/REPO_NAME.git
git branch -M main
git push -u origin main
```

**Using SSH (if you have SSH keys configured):**
```bash
git remote add origin git@github.com:cyberspace-git/REPO_NAME.git
git branch -M main
git push -u origin main
```

### Step 6: Authenticate

When using HTTPS, Git will prompt for credentials:
- **Username**: Your GitHub username (cyberspace-git or your username)
- **Password**: Use a Personal Access Token (not your GitHub password)
  - Create token: https://github.com/settings/tokens
  - Select scopes: `repo` (full control of private repositories)

## Recommended Repository Settings

### Repository Name
- `security-assessment-tool` (hyphenated, lowercase)

### Description
```
Windows-based security assessment tool for information gathering, scanning, enumeration, vulnerability assessment, threat assessment, and risk analysis
```

### Topics/Tags (add these in repository settings)
- `security-assessment`
- `penetration-testing`
- `vulnerability-scanner`
- `network-scanner`
- `python`
- `tkinter`
- `cybersecurity`
- `osint`

### License (Optional)
Consider adding a license file. Common choices:
- MIT License (permissive)
- Apache License 2.0 (permissive)
- GPL-3.0 (copyleft)

## Post-Upload Checklist

After successfully uploading:

- [ ] Verify all files are uploaded correctly
- [ ] Check README.md displays properly on GitHub
- [ ] Review .gitignore to ensure sensitive files aren't uploaded
- [ ] Add repository description and topics
- [ ] Consider adding a license file
- [ ] Update repository settings (description, website if applicable)
- [ ] Create a release tag for v1.0.1:
  ```bash
  git tag -a v1.0.1 -m "Release version 1.0.1"
  git push origin v1.0.1
  ```

## Future Updates

To push future changes:

```bash
git add .
git commit -m "Description of changes"
git push
```

## Troubleshooting

### Authentication Issues
- Use Personal Access Token instead of password for HTTPS
- Or set up SSH keys: https://docs.github.com/en/authentication/connecting-to-github-with-ssh

### Remote Already Exists
If you get "remote origin already exists" error:
```bash
git remote remove origin
git remote add origin https://github.com/cyberspace-git/REPO_NAME.git
```

### Branch Name Issues
If your default branch is `master` instead of `main`:
```bash
git branch -M main
git push -u origin main
```

## Support

If you encounter any issues, refer to:
- GitHub Docs: https://docs.github.com/
- Git Documentation: https://git-scm.com/doc

