#!/bin/bash
# =============================================================================
# Pre-receive hook: Gitignore Filter
# =============================================================================
# Blocks pushes containing files that match patterns in config/.gitignore
#
# Exit codes:
#   0 - Push approved
#   1 - Push rejected (files match gitignore patterns)
#   2 - Push requires manual approval (not used by this hook)
# =============================================================================

set -e

# Get the directory where this script is located
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GITIGNORE_FILE="$SCRIPT_DIR/../config/.gitignore"

# If no gitignore file exists, allow the push
if [ ! -f "$GITIGNORE_FILE" ]; then
	echo "INFO: Gitignore filter not configured ($GITIGNORE_FILE not found)"
	exit 0
fi

# Create a temporary git repository for gitignore pattern checking
# This allows us to use git's native gitignore parsing
TEMP_REPO=$(mktemp -d)
cleanup() { rm -rf "$TEMP_REPO"; }
trap cleanup EXIT

# Initialize temp repo with our gitignore patterns
git init -q "$TEMP_REPO"
cp "$GITIGNORE_FILE" "$TEMP_REPO/.gitignore"

blocked_files=()

# Read push info from stdin (format: <old_commit> <new_commit> <ref_name>)
while read -r oldrev newrev refname; do
	# Skip if refs are empty
	[ -z "$newrev" ] && continue

	# Handle deleted branch (newrev is all zeros)
	if [ "$newrev" = "0000000000000000000000000000000000000000" ]; then
		continue
	fi

	# Get list of files changed in this push
	if [ "$oldrev" = "0000000000000000000000000000000000000000" ]; then
		# New branch - check all files in the new commit tree
		files=$(git diff-tree --no-commit-id --name-only -r "$newrev" 2>/dev/null || true)
	else
		# Existing branch - check only changed files
		files=$(git diff --name-only "$oldrev" "$newrev" 2>/dev/null || true)
	fi

	[ -z "$files" ] && continue

	# Check each file against gitignore patterns
	while IFS= read -r file; do
		[ -z "$file" ] && continue

		# Create the file path in temp repo for gitignore checking
		file_dir="$TEMP_REPO/$(dirname "$file")"
		mkdir -p "$file_dir" 2>/dev/null || true
		touch "$TEMP_REPO/$file"

		# Check if this file would be ignored by gitignore patterns
		if (cd "$TEMP_REPO" && git check-ignore -q "$file" 2>/dev/null); then
			blocked_files+=("$file")
		fi

		# Clean up for next iteration
		rm -f "$TEMP_REPO/$file"
	done <<<"$files"
done

# If any files were blocked, reject the push
if [ ${#blocked_files[@]} -gt 0 ]; then
	echo "=========================================="
	echo "PUSH BLOCKED: Files violate gitignore policy"
	echo "=========================================="
	echo ""
	echo "The following files are not allowed to be pushed:"
	echo ""
	printf '  - %s\n' "${blocked_files[@]}"
	echo ""
	echo "These files match patterns in the server's gitignore policy."
	echo "Please remove them from your commits before pushing."
	echo ""
	echo "To remove a file from git tracking (but keep locally):"
	echo "  git rm --cached <file>"
	echo "  git commit --amend"
	echo ""
	exit 1
fi

# All files passed - approve the push
exit 0
