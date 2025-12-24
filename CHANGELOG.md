# Changelog

All notable changes to the Security Assessment Tool will be documented in this file.

## [Unreleased]

### Added
- GitHub repository setup scripts and documentation
- MIT License file
- GitHub badges in README
- Comprehensive GitHub setup guide (GITHUB_SETUP.md)
- Automated setup scripts for Windows (setup_github.bat) and Linux/Mac (setup_github.sh)

### Fixed
- **Vulnerability Assessment**: Fixed bug where vulnerabilities were accumulating across multiple assessments. The `vulnerabilities` list is now cleared at the start of each assessment, ensuring each target's vulnerabilities are counted independently.
- **SSL Certificate Parsing**: Fixed unreliable timezone parsing in certificate expiration checks. The `%Z` timezone specifier in `strptime` was replaced with a more robust method that strips the timezone string before parsing, preventing silent failures when checking certificate expiration dates.

### Changed
- Improved error handling in SSL/TLS vulnerability checks to provide better error messages when certificate parsing fails.

## [Initial Release]

### Features
- Information Gathering (OSINT) module
- Network and Port Scanning module
- Enumeration module (Service, User, DNS, SMB)
- Vulnerability Assessment module
- Threat Assessment & Management module
- Risk Analysis module
- Report Generation (PDF, HTML, TXT, JSON formats)
- Windows-based GUI interface

