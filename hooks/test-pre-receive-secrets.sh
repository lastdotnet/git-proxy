#!/usr/bin/env bash
#
# Test harness for pre-receive-secrets.sh
# Tests pattern detection against various secret types
#

# Don't use set -e in test script - we want to run all tests even if some fail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOK_SCRIPT="$SCRIPT_DIR/pre-receive-secrets.sh"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

TESTS_PASSED=0
TESTS_FAILED=0

test_pattern() {
	local test_name="$1"
	local diff_content="$2"
	local should_detect="$3" # "true" or "false"
	local pattern="$4"
	local description="$5"

	# Only scan added lines (lines starting with +, but not +++ header)
	local results
	results=$(echo "$diff_content" | grep '^+' 2>/dev/null | grep -v '^+++' 2>/dev/null | rg -ie "$pattern" 2>/dev/null || true)

	local detected="false"
	if [ -n "$results" ]; then
		detected="true"
	fi

	if [ "$detected" = "$should_detect" ]; then
		echo -e "${GREEN}PASS${NC}: $test_name"
		TESTS_PASSED=$((TESTS_PASSED + 1))
		return 0
	else
		echo -e "${RED}FAIL${NC}: $test_name"
		echo "  Expected detection: $should_detect, Got: $detected"
		echo "  Pattern: $pattern"
		echo "  Content: $(echo "$diff_content" | head -3 | tr '\n' ' ')"
		TESTS_FAILED=$((TESTS_FAILED + 1))
		return 1
	fi
}

test_sensitive_file() {
	local test_name="$1"
	local filename="$2"
	local should_detect="$3"

	local results
	results=$(echo "$filename" | rg -i '\.(pem|key|p12|pfx)$|^\.env|id_rsa|credentials\.json|secrets\.json|\.tfstate$' 2>/dev/null || true)

	local detected="false"
	if [ -n "$results" ]; then
		detected="true"
	fi

	if [ "$detected" = "$should_detect" ]; then
		echo -e "${GREEN}PASS${NC}: $test_name"
		TESTS_PASSED=$((TESTS_PASSED + 1))
	else
		echo -e "${RED}FAIL${NC}: $test_name"
		echo "  Expected detection: $should_detect, Got: $detected"
		echo "  Filename: $filename"
		TESTS_FAILED=$((TESTS_FAILED + 1))
	fi
}

echo -e "\n${CYAN}========================================${NC}"
echo -e "${CYAN}  Pre-receive Secrets Hook Test Suite  ${NC}"
echo -e "${CYAN}========================================${NC}\n"

# ============================================
# TEST GROUP 1: AWS Credentials
# ============================================
echo -e "${YELLOW}--- AWS Credentials Tests ---${NC}"

test_pattern \
	"AWS Access Key ID - Added line" \
	"+AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE" \
	"true" \
	"AKIA[0-9A-Z]{16}" \
	"AWS Access Key ID"

test_pattern \
	"AWS Access Key ID - Removed line (should NOT detect)" \
	"-AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE" \
	"false" \
	"AKIA[0-9A-Z]{16}" \
	"AWS Access Key ID"

test_pattern \
	"AWS Access Key ID - Context line (should NOT detect)" \
	" AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE" \
	"false" \
	"AKIA[0-9A-Z]{16}" \
	"AWS Access Key ID"

# ============================================
# TEST GROUP 2: GitHub Tokens
# ============================================
echo -e "\n${YELLOW}--- GitHub Token Tests ---${NC}"

test_pattern \
	"GitHub PAT (ghp_) - Added line" \
	"+GITHUB_TOKEN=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" \
	"true" \
	"ghp_[a-zA-Z0-9]{36}" \
	"GitHub Personal Access Token"

test_pattern \
	"GitHub PAT - Removed line (should NOT detect)" \
	"-GITHUB_TOKEN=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" \
	"false" \
	"ghp_[a-zA-Z0-9]{36}" \
	"GitHub Personal Access Token"

test_pattern \
	"GitHub OAuth Token (gho_) - Added" \
	"+token: gho_abcdefghijklmnopqrstuvwxyz1234567890" \
	"true" \
	"gho_[a-zA-Z0-9]{36}" \
	"GitHub OAuth Token"

test_pattern \
	"GitHub App Token (ghs_) - Added" \
	"+const token = 'ghs_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij'" \
	"true" \
	"ghs_[a-zA-Z0-9]{36}" \
	"GitHub App Token"

# ============================================
# TEST GROUP 3: Private Keys
# ============================================
echo -e "\n${YELLOW}--- Private Key Tests ---${NC}"

test_pattern \
	"RSA Private Key - Added" \
	"+-----BEGIN RSA PRIVATE KEY-----" \
	"true" \
	"-----BEGIN (RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----" \
	"Private Key"

test_pattern \
	"EC Private Key - Added" \
	"+-----BEGIN EC PRIVATE KEY-----" \
	"true" \
	"-----BEGIN (RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----" \
	"Private Key"

test_pattern \
	"OpenSSH Private Key - Added" \
	"+-----BEGIN OPENSSH PRIVATE KEY-----" \
	"true" \
	"-----BEGIN (RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----" \
	"Private Key"

test_pattern \
	"Private Key - Removed (should NOT detect)" \
	"------BEGIN RSA PRIVATE KEY-----" \
	"false" \
	"-----BEGIN (RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----" \
	"Private Key"

# ============================================
# TEST GROUP 4: API Keys (OpenAI, Anthropic, etc)
# ============================================
echo -e "\n${YELLOW}--- API Key Tests ---${NC}"

test_pattern \
	"OpenAI API Key (sk-proj-) - Added" \
	"+OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJ12" \
	"true" \
	"sk-proj-[a-zA-Z0-9]{48,}" \
	"OpenAI API Key"

test_pattern \
	"OpenAI API Key (legacy sk-) - Added" \
	"+api_key = 'sk-abcdefghijklmnopqrstuvwx'" \
	"true" \
	"sk-[a-zA-Z0-9]{20,}" \
	"OpenAI API Key (legacy)"

test_pattern \
	"Generic API Key pattern - Added" \
	"+api_key = 'super_secret_key_12345678901234567890'" \
	"true" \
	"(api_key|apikey|api_secret|access_key|secret_key)\s*[:=]\s*['\"][^'\"]{20,}['\"]" \
	"API Key/Secret"

# ============================================
# TEST GROUP 5: Other Service Tokens
# ============================================
echo -e "\n${YELLOW}--- Other Service Token Tests ---${NC}"

test_pattern \
	"Stripe Live Key - Added" \
	"+STRIPE_KEY=sk_live_abcdefghijklmnopqrstuvwxyz" \
	"true" \
	"sk_live_[a-zA-Z0-9]{24,}" \
	"Stripe Live Secret Key"

test_pattern \
	"Stripe Test Key - Added" \
	"+stripe_secret = 'sk_test_1234567890abcdefghijklmn'" \
	"true" \
	"sk_test_[a-zA-Z0-9]{24,}" \
	"Stripe Test Secret Key"

test_pattern \
	"Slack Token (xoxb) - Added" \
	"+SLACK_BOT_TOKEN=xoxb-1234567890-abcdefghij" \
	"true" \
	"xox[baprs]-[a-zA-Z0-9\-]{10,}" \
	"Slack Token"

test_pattern \
	"Google API Key - Added" \
	"+GOOGLE_API_KEY=AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe" \
	"true" \
	"AIza[0-9A-Za-z_\-]{35}" \
	"Google API Key"

test_pattern \
	"GitLab PAT - Added" \
	"+GITLAB_TOKEN=glpat-abcdefghij1234567890" \
	"true" \
	"glpat-[a-zA-Z0-9_\-]{20}" \
	"GitLab Personal Access Token"

# ============================================
# TEST GROUP 6: JWT Tokens
# ============================================
echo -e "\n${YELLOW}--- JWT Token Tests ---${NC}"

test_pattern \
	"JWT Token - Added" \
	"+Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U" \
	"true" \
	"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}" \
	"JWT Token"

test_pattern \
	"JWT Token - Removed (should NOT detect)" \
	"-const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'" \
	"false" \
	"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}" \
	"JWT Token"

# ============================================
# TEST GROUP 7: Database Connection Strings
# ============================================
echo -e "\n${YELLOW}--- Database Connection String Tests ---${NC}"

test_pattern \
	"PostgreSQL Connection String - Added" \
	"+DATABASE_URL=postgres://user:password123@localhost:5432/mydb" \
	"true" \
	"(mongodb|postgres|postgresql|mysql|redis)://[^:/@\s]+:[^:/@\s]+@" \
	"Database Connection String with Credentials"

test_pattern \
	"MongoDB Connection String - Added" \
	"+MONGO_URI='mongodb://admin:secretpass@cluster0.mongodb.net/db'" \
	"true" \
	"(mongodb|postgres|postgresql|mysql|redis)://[^:/@\s]+:[^:/@\s]+@" \
	"Database Connection String with Credentials"

test_pattern \
	"MySQL Connection String - Added" \
	"+mysql://root:mysecretpassword@db.example.com/production" \
	"true" \
	"(mongodb|postgres|postgresql|mysql|redis)://[^:/@\s]+:[^:/@\s]+@" \
	"Database Connection String with Credentials"

test_pattern \
	"Redis Connection String - Added" \
	"+REDIS_URL=redis://default:myredispassword@redis.example.com:6379" \
	"true" \
	"(mongodb|postgres|postgresql|mysql|redis)://[^:/@\s]+:[^:/@\s]+@" \
	"Database Connection String with Credentials"

# ============================================
# TEST GROUP 8: Passwords
# ============================================
echo -e "\n${YELLOW}--- Password Pattern Tests ---${NC}"

test_pattern \
	"Password in quotes - Added" \
	"+password = 'mysecretpassword123'" \
	"true" \
	"(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]" \
	"Password"

test_pattern \
	"Password short (under 8 chars - should NOT detect)" \
	"+password = 'short'" \
	"false" \
	"(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]" \
	"Password"

# ============================================
# TEST GROUP 9: Sensitive Filenames
# ============================================
echo -e "\n${YELLOW}--- Sensitive Filename Tests ---${NC}"

test_sensitive_file "Detect .env file" ".env" "true"
test_sensitive_file "Detect .env.local file" ".env.local" "true"
test_sensitive_file "Detect .pem file" "server.pem" "true"
test_sensitive_file "Detect .key file" "private.key" "true"
test_sensitive_file "Detect id_rsa" "id_rsa" "true"
test_sensitive_file "Detect credentials.json" "credentials.json" "true"
test_sensitive_file "Detect secrets.json" "secrets.json" "true"
test_sensitive_file "Detect .tfstate" "terraform.tfstate" "true"
test_sensitive_file "Detect .p12 file" "cert.p12" "true"
test_sensitive_file "Regular JS file (should NOT detect)" "index.js" "false"
test_sensitive_file "Regular JSON file (should NOT detect)" "config.json" "false"
test_sensitive_file "README (should NOT detect)" "README.md" "false"

# ============================================
# TEST GROUP 10: Edge Cases - Diff Headers
# ============================================
echo -e "\n${YELLOW}--- Edge Cases: Diff Headers ---${NC}"

test_pattern \
	"Diff header +++ should NOT be scanned" \
	"+++ b/config.js" \
	"false" \
	"AKIA[0-9A-Z]{16}" \
	"AWS Access Key ID"

# Even if the header happened to contain a secret-like pattern
test_pattern \
	"Diff header with pattern-like content - NOT detected" \
	"+++ b/AKIAIOSFODNN7EXAMPLE.txt" \
	"false" \
	"AKIA[0-9A-Z]{16}" \
	"AWS Access Key ID"

# ============================================
# TEST GROUP 11: Authorization Headers
# ============================================
echo -e "\n${YELLOW}--- Authorization Header Tests ---${NC}"

test_pattern \
	"Basic Auth Header - Added" \
	"+Authorization: Basic dXNlcm5hbWU6cGFzc3dvcmQxMjM0NTY=" \
	"true" \
	"Authorization:\s*(Basic|Bearer)\s+[A-Za-z0-9+/=]{20,}" \
	"Authorization Header"

test_pattern \
	"Bearer Auth Header - Added" \
	"+Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9abcdef" \
	"true" \
	"Authorization:\s*(Basic|Bearer)\s+[A-Za-z0-9+/=]{20,}" \
	"Authorization Header"

# ============================================
# TEST GROUP 12: GCP Service Account
# ============================================
echo -e "\n${YELLOW}--- GCP Service Account Tests ---${NC}"

test_pattern \
	"GCP Service Account JSON - Added" \
	'+  "type": "service_account",' \
	"true" \
	'"type":\s*"service_account"' \
	"GCP Service Account JSON"

# ============================================
# SUMMARY
# ============================================
echo -e "\n${CYAN}========================================${NC}"
echo -e "${CYAN}  Test Results Summary                  ${NC}"
echo -e "${CYAN}========================================${NC}"
echo -e "Tests Passed: ${GREEN}$TESTS_PASSED${NC}"
echo -e "Tests Failed: ${RED}$TESTS_FAILED${NC}"
echo ""

if [ $TESTS_FAILED -eq 0 ]; then
	echo -e "${GREEN}All tests passed!${NC}"
	exit 0
else
	echo -e "${RED}Some tests failed!${NC}"
	exit 1
fi
