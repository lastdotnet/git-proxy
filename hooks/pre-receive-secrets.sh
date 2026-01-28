#!/usr/bin/env bash
#
# Pre-receive hook to detect secrets and credentials
# For use with GitProxy - flags commits for manual review when secrets are detected
#
# Exit codes (GitProxy convention):
#   0 - Push approved (no secrets detected)
#   1 - Push rejected (critical error)
#   2 - Push flagged for manual review (secrets detected)
#
# Installation: Place in hooks directory and configure GitProxy to use this hook
#

set -e

# Colors for output
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Check if ripgrep is installed
if ! command -v rg &>/dev/null; then
	echo -e "${RED}Error: ripgrep (rg) is not installed.${NC}"
	echo "Install with: brew install ripgrep (macOS) or apt install ripgrep (Linux)"
	exit 1
fi

# Flag to track if secrets were found
SECRETS_FOUND=0

# Store findings for summary
declare -a FINDINGS=()

# Function to check pattern and report findings
check_pattern() {
	local pattern="$1"
	local description="$2"
	local diff_content="$3"
	local results

	# Validate pattern contains only safe regex characters (alphanumeric, common regex syntax)
	# This prevents shell metacharacter injection via malicious patterns
	if [[ ! "$pattern" =~ ^[a-zA-Z0-9_.\/\|\[\]\(\)\{\}\^\$\*\+\?\-:\\[:space:]\"\'\=]+$ ]]; then
		echo -e "${RED}Invalid pattern detected, skipping: $description${NC}" >&2
		return
	fi

	# Only scan added lines (lines starting with +, but not +++ header)
	# Use printf to safely pass diff content (avoids issues with special characters)
	# Use -- to terminate rg options (prevents pattern from being interpreted as flags)
	results=$(printf '%s\n' "$diff_content" | grep '^+' | grep -v '^+++' | rg -ie -- "$pattern" 2>/dev/null || true)

	if [ -n "$results" ]; then
		if [ $SECRETS_FOUND -eq 0 ]; then
			echo -e "\n${YELLOW}=======================================================${NC}"
			echo -e "${YELLOW}  PUSH FLAGGED FOR REVIEW - Potential secrets detected${NC}"
			echo -e "${YELLOW}=======================================================${NC}\n"
		fi
		echo -e "${CYAN}>>> $description${NC}"
		# Show first 5 matches, masking potential secrets
		echo "$results" | head -5 | sed 's/\(.\{60\}\).*/\1.../'
		local match_count
		match_count=$(echo "$results" | wc -l | tr -d ' ')
		if [ "$match_count" -gt 5 ]; then
			echo -e "${YELLOW}   ... and $((match_count - 5)) more matches${NC}"
		fi
		echo ""
		FINDINGS+=("$description")
		SECRETS_FOUND=1
	fi
}

# Function to check for sensitive file additions
check_sensitive_files() {
	local changed_files="$1"
	local sensitive_files

	sensitive_files=$(echo "$changed_files" | rg -i '\.(pem|key|p12|pfx)$|^\.env|id_rsa|credentials\.json|secrets\.json|\.tfstate$' 2>/dev/null || true)

	if [ -n "$sensitive_files" ]; then
		if [ $SECRETS_FOUND -eq 0 ]; then
			echo -e "\n${YELLOW}=======================================================${NC}"
			echo -e "${YELLOW}  PUSH FLAGGED FOR REVIEW - Potential secrets detected${NC}"
			echo -e "${YELLOW}=======================================================${NC}\n"
		fi
		echo -e "${CYAN}>>> Sensitive Filenames${NC}"
		echo "$sensitive_files"
		echo ""
		FINDINGS+=("Sensitive Filenames")
		SECRETS_FOUND=1
	fi
}

echo -e "${GREEN}Scanning push for secrets...${NC}"

# Read refs from stdin (pre-receive hook format)
while read -r old_sha new_sha ref_name; do
	# Skip delete operations
	if [ "$new_sha" = "0000000000000000000000000000000000000000" ]; then
		continue
	fi

	# Determine the diff range
	if [ "$old_sha" = "0000000000000000000000000000000000000000" ]; then
		# New branch - use --root to show initial commit content
		DIFF_RANGE="$new_sha"
		DIFF_CMD="git diff-tree --root --no-commit-id -r -p $new_sha"
		# Only get added/copied/modified files, not deleted (--diff-filter=ACM)
		ADDED_FILES=$(git diff-tree --root --no-commit-id -r --name-only --diff-filter=ACM "$new_sha" 2>/dev/null || true)
	else
		# Existing branch - diff between old and new
		DIFF_RANGE="$old_sha..$new_sha"
		DIFF_CMD="git diff $old_sha $new_sha"
		# Only get added/copied/modified files, not deleted (--diff-filter=ACM)
		ADDED_FILES=$(git diff --name-only --diff-filter=ACM "$old_sha" "$new_sha" 2>/dev/null || true)
	fi

	echo -e "Scanning ref: ${CYAN}$ref_name${NC} ($DIFF_RANGE)"

	# Get the full diff content
	DIFF_CONTENT=$(eval "$DIFF_CMD" 2>/dev/null || true)

	if [ -z "$DIFF_CONTENT" ]; then
		continue
	fi

	# AWS Credentials
	check_pattern "AKIA[0-9A-Z]{16}" "AWS Access Key ID" "$DIFF_CONTENT"
	check_pattern "(aws_access_key_id|aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{20,}['\"]?" "AWS Credentials" "$DIFF_CONTENT"

	# Private Keys
	check_pattern "-----BEGIN (RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----" "Private Key" "$DIFF_CONTENT"

	# Generic High-Value Secrets
	check_pattern "(api_key|apikey|api_secret|access_key|secret_key)\s*[:=]\s*['\"][^'\"]{20,}['\"]" "API Key/Secret" "$DIFF_CONTENT"
	check_pattern "(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]" "Password" "$DIFF_CONTENT"
	check_pattern "(bearer|token)\s*[:=]\s*['\"][^'\"]{20,}['\"]" "Bearer Token/Auth Token" "$DIFF_CONTENT"

	# GitHub Tokens
	check_pattern "ghp_[a-zA-Z0-9]{36}" "GitHub Personal Access Token" "$DIFF_CONTENT"
	check_pattern "gho_[a-zA-Z0-9]{36}" "GitHub OAuth Token" "$DIFF_CONTENT"
	check_pattern "ghs_[a-zA-Z0-9]{36}" "GitHub App Token" "$DIFF_CONTENT"
	check_pattern "github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}" "GitHub Fine-grained PAT" "$DIFF_CONTENT"

	# Other Service Tokens
	check_pattern "glpat-[a-zA-Z0-9_\-]{20}" "GitLab Personal Access Token" "$DIFF_CONTENT"
	check_pattern "sk_live_[a-zA-Z0-9]{24,}" "Stripe Live Secret Key" "$DIFF_CONTENT"
	check_pattern "sk_test_[a-zA-Z0-9]{24,}" "Stripe Test Secret Key" "$DIFF_CONTENT"
	check_pattern "xox[baprs]-[a-zA-Z0-9\-]{10,}" "Slack Token" "$DIFF_CONTENT"
	check_pattern "AIza[0-9A-Za-z_\-]{35}" "Google API Key" "$DIFF_CONTENT"
	check_pattern "sk-proj-[a-zA-Z0-9]{48,}" "OpenAI API Key" "$DIFF_CONTENT"
	check_pattern "sk-[a-zA-Z0-9]{20,}" "OpenAI API Key (legacy)" "$DIFF_CONTENT"

	# JWT Tokens
	check_pattern "eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}" "JWT Token" "$DIFF_CONTENT"

	# Connection Strings
	check_pattern "(mongodb|postgres|postgresql|mysql|redis)://[^:/@\s]+:[^:/@\s]+@" "Database Connection String with Credentials" "$DIFF_CONTENT"
	check_pattern "Server=.*;Password=.*;User ID=.*" "SQL Server Connection String" "$DIFF_CONTENT"

	# Environment Variable Assignments
	check_pattern "^[A-Z_]+_(KEY|SECRET|TOKEN|PASSWORD|PASS|PWD)\s*=\s*.{8,}" "Environment Variable with Sensitive Name" "$DIFF_CONTENT"

	# Authorization Headers
	check_pattern "Authorization:\s*(Basic|Bearer)\s+[A-Za-z0-9+/=]{20,}" "Authorization Header" "$DIFF_CONTENT"

	# GCP Service Account
	check_pattern '"type":\s*"service_account"' "GCP Service Account JSON" "$DIFF_CONTENT"

	# Check for sensitive files being added
	check_sensitive_files "$ADDED_FILES"

done

# Final result
if [ $SECRETS_FOUND -eq 1 ]; then
	echo -e "${YELLOW}=======================================================${NC}"
	echo -e "${YELLOW}  This push requires manual review before proceeding.${NC}"
	echo -e "${YELLOW}=======================================================${NC}"
	echo ""
	echo -e "Findings summary:"
	for finding in "${FINDINGS[@]}"; do
		echo -e "  - $finding"
	done
	echo ""
	echo -e "What to do:"
	echo -e "  1. Review the flagged content carefully"
	echo -e "  2. If these are false positives, a reviewer can approve the push"
	echo -e "  3. If real secrets, remove them and use environment variables"
	echo -e "  4. Add sensitive files to .gitignore"
	echo ""
	# Exit 2 = Flag for manual review (GitProxy convention)
	exit 2
else
	echo -e "${GREEN}No secrets detected. Push approved.${NC}"
	exit 0
fi
