# Token Checker

GitHub token capability auditor. Analyzes Personal Access Tokens to determine their permissions, accessible resources, and potential security implications.

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Pass token as argument
python token_checker.py ghp_xxxxx

# Or use environment variable
export GITHUB_TOKEN=ghp_xxxxx
python token_checker.py

# Output as JSON
python token_checker.py --json ghp_xxxxx > report.json

# Check access to specific organization
python token_checker.py --org Zenith-Foundation ghp_xxxxx
```

## What It Checks

- **Token Type**: Classic PAT vs Fine-grained token
- **OAuth Scopes**: Full list of granted scopes
- **User Info**: Authenticated user details
- **Organizations**: Accessible orgs and role (member/admin)
- **Repositories**: Accessible repos with permission levels (read/push/admin)
- **Packages**: Access to GitHub Container Registry (ghcr.io)
- **Rate Limits**: Current API rate limit status

## Security Recommendations

The tool flags potentially dangerous permissions:
- `repo` scope (full repository access)
- `admin:org` (organization admin)
- `write:packages` / `delete:packages` (container registry access)
- `workflow` (GitHub Actions modification)

## Example Output

```
============================================================
GitHub Token Capability Audit
============================================================
Timestamp: 2024-01-31T12:00:00

[1/5] Checking token type and scopes...
[2/5] Checking rate limits...
[3/5] Checking organization access...
[4/5] Checking repository access...
[5/5] Checking package/container access...

============================================================
AUDIT RESULTS
============================================================

Token Type: personal_access_token

Authenticated User:
  Login: username
  ID: 12345
  Type: User

OAuth Scopes (5):
  - read:org
  - repo
  - workflow
  - write:packages

Organization Access (2):
  - LaconicNetwork (role: member)
  - Zenith-Foundation (role: member)

Repository Access (50 sampled):
  - Private repos: 35
  - Admin access: 10
  - Push access: 45

============================================================
SECURITY RECOMMENDATIONS
============================================================
⚠️  Token has 'repo' scope - full access to all repositories
⚠️  Token can push to container registry
⚠️  Token can modify GitHub Actions workflows
```
