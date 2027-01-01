#!/usr/bin/env bash
set -euo pipefail

# Vigolium CLI Installation Script
# Installs the latest @vigolium/vigolium release from the npm registry (no
# npm/node required). If that fails for any reason, it installs the latest
# GitHub release instead. Both sources are asked for their latest version at
# run time, so this script does not change from release to release.
#
# VIGOLIUM_INSTALL_MODE=github skips npm and installs from GitHub directly.

# Configuration
VIGOLIUM_HOME="${VIGOLIUM_HOME:-$HOME/.vigolium}"
BIN_DIR="$HOME/.local/bin"
INSTALL_MODE="${VIGOLIUM_INSTALL_MODE:-npm}"
GITHUB_RELEASES="https://github.com/vigolium/vigolium/releases"
# Where the GitHub install reads its files. Empty resolves the release on GitHub;
# a mirror must hold metadata.json, checksums.txt and the archives side by side.
BASE_URL="${VIGOLIUM_INSTALL_BASE_URL:-}"
NPM_REGISTRY="${VIGOLIUM_NPM_REGISTRY:-https://registry.npmjs.org}"
NPM_PKG="@vigolium/vigolium"
NPM_PKG_ENC="@vigolium%2Fvigolium"   # URL-encoded scoped name
NPM_DIST_TAG="${VIGOLIUM_NPM_TAG:-latest}"  # which dist-tag to install
VERSION="${VIGOLIUM_VERSION:-}"  # GitHub installs only: pin a release instead of the latest
PLATFORM=""       # detected platform, e.g. darwin_arm64
PLATFORM_TAG=""   # npm platform tag, e.g. darwin-arm64
TARBALL_URL=""    # resolved per-platform tarball URL
TARBALL_FILENAME=""
TARBALL_INTEGRITY="" # dist.integrity (SRI sha512) from the registry
TARBALL_SHA256="" # sha256 from the release checksums.txt

# Public minisign key that signs each release's checksums.txt (slot 0 of
# pkg/selfupdate/keys.go). GitHub installs check the signature when `minisign`
# is on PATH; the sha256 check against checksums.txt always runs.
MINISIGN_PUBKEY="${VIGOLIUM_MINISIGN_PUBKEY:-RWRFygL+4hNxGBX7o1N8ye9P76suTEmA/5TAoowxAPqN10HTS7maI6cQ}"

TARBALL_PATH="$VIGOLIUM_HOME/vigolium-install-tarball.tgz"
EXTRACT_DIR="$VIGOLIUM_HOME/vigolium-install-extract"
STAGED_BINARY="$BIN_DIR/vigolium.new"

# Retry configuration
MAX_RETRIES=6
INITIAL_RETRY_DELAY=2  # seconds

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
LIGHT_GREEN='\033[1;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Cleanup on interrupt
cleanup() {
	echo -e "\n${YELLOW}Installation interrupted...${NC}"
	rm -rf "$VIGOLIUM_HOME/vigolium-install-"* 2>/dev/null || true
	exit 1
}

trap cleanup INT TERM

log() {
	echo -e "${BLUE}[INFO]${NC} $1" >&2
}

warn() {
	echo -e "${YELLOW}[WARN]${NC} $1" >&2
}

error() {
	echo -e "${RED}[ERROR]${NC} $1" >&2
	exit 1
}

success() {
	echo -e "${GREEN}[SUCCESS]${NC} $1" >&2
}

# Check if command exists
command_exists() {
	command -v "$1" >/dev/null 2>&1
}

# Require command to exist or exit with error
need_cmd() {
	if ! command_exists "$1"; then
		error "need '$1' (command not found)"
	fi
}

JQ=""
B64_DECODE=""

# Check all prerequisite commands upfront
check_prereqs() {
	for cmd in uname mktemp chmod mkdir rm mv tar grep awk cut head sed basename touch find gzip; do
		need_cmd "$cmd"
	done

	command_exists shasum || { need_cmd sha256sum; need_cmd sha512sum; }

	# jq is optional: used when present for robust JSON parsing, otherwise a
	# grep/sed fallback handles the small flat registry documents we fetch.
	if command_exists jq; then
		JQ="$(command -v jq)"
	fi
}

# Print a file's SHA digest in hex. $1 = 256 or 512, $2 = file
sha_hex() {
	if command_exists shasum; then
		shasum -a "$1" "$2"
	else
		"sha${1}sum" "$2"
	fi | cut -d' ' -f1
}

# Find a way to decode the base64 digests npm publishes (npm installs only).
find_base64_decoder() {
	need_cmd od
	if printf 'QQ==' | base64 --decode >/dev/null 2>&1; then
		B64_DECODE="base64 --decode"
	elif printf 'QQ==' | base64 -d >/dev/null 2>&1; then
		B64_DECODE="base64 -d"
	elif printf 'QQ==' | base64 -D >/dev/null 2>&1; then
		B64_DECODE="base64 -D"
	elif command_exists openssl; then
		B64_DECODE="openssl base64 -d -A"
	else
		error "need 'base64' or 'openssl' to check the npm integrity digest (command not found)"
	fi
}

# Detect target platform for CLI binary
detect_platform() {
	local platform
	platform="$(uname -s) $(uname -m)"

	case $platform in
		'Darwin x86_64')
			target=darwin_amd64
			;;
		'Darwin arm64')
			target=darwin_arm64
			;;
		'Linux aarch64' | 'Linux arm64')
			target=linux_arm64
			;;
		'Linux riscv64')
			error 'Not supported on riscv64'
			;;
		MINGW* | MSYS* | CYGWIN* | Windows_NT*)
			error "Windows is not supported yet. Please build from source instead: https://github.com/vigolium/vigolium#build-from-source"
			;;
		'Linux x86_64' | *)
			target=linux_amd64
			;;
	esac

	# Check for Rosetta 2 on macOS
	if [[ "$target" == "darwin_amd64" ]]; then
		if [[ $(sysctl -n sysctl.proc_translated 2>/dev/null) = 1 ]]; then
			target=darwin_arm64
			log "Your shell is running in Rosetta 2. Using $target instead"
		fi
	fi

	echo "$target"
}

# Map the detected goreleaser-style target to the npm platform tag used by
# @vigolium/vigolium per-platform packages.
npm_platform_tag() {
	case "$1" in
		darwin_amd64) echo "darwin-x64" ;;
		darwin_arm64) echo "darwin-arm64" ;;
		linux_amd64)  echo "linux-x64" ;;
		linux_arm64)  echo "linux-arm64" ;;
		*) error "Unsupported platform for npm install: $1" ;;
	esac
}

# Robust downloader that handles snap curl issues with retry logic.
#   $1 = url, $2 = output file, $3 = progress: 0 (default, silent) | 1 (show
#   progress bar on stderr — useful for large downloads on slow links)
downloader() {
	local url="$1"
	local output_file="$2"
	local progress="${3:-0}"
	local attempt=1
	local delay=$INITIAL_RETRY_DELAY

	# Check if we have a broken snap curl
	local snap_curl=0
	if command_exists curl; then
		local curl_path
		curl_path=$(command -v curl)
		if [[ "$curl_path" == *"/snap/"* ]]; then
			snap_curl=1
		fi
	fi

	while [[ $attempt -le $MAX_RETRIES ]]; do
		# Remove any partial download from previous attempt
		rm -f "$output_file" 2>/dev/null || true

		local download_success=0

		# Check if we have a working (non-snap) curl
		if command_exists curl && [[ $snap_curl -eq 0 ]]; then
			if [[ $progress -eq 1 ]]; then
				# -#: progress bar to stderr; -fL: fail on HTTP errors, follow redirects
				if curl -#fL "$url" -o "$output_file"; then
					download_success=1
				fi
			else
				if curl -fsSL "$url" -o "$output_file" 2>/dev/null; then
					download_success=1
				fi
			fi
		# Try wget for both no curl and the broken snap curl
		elif command_exists wget; then
			if [[ $progress -eq 1 ]]; then
				# --show-progress: progress bar to stderr (leave stderr open)
				if wget -q --show-progress "$url" -O "$output_file"; then
					download_success=1
				fi
			else
				if wget -q --show-progress "$url" -O "$output_file" 2>/dev/null; then
					download_success=1
				fi
			fi
		# If we can't fall back from broken snap curl to wget, report the broken snap curl
		elif [[ $snap_curl -eq 1 ]]; then
			error "curl installed with snap cannot download files due to missing permissions. Please uninstall it and reinstall curl with a different package manager (e.g., apt)."
		else
			error "Neither curl nor wget found. Please install one of them."
		fi

		if [[ $download_success -eq 1 ]]; then
			return 0
		fi

		# Download failed
		if [[ $attempt -lt $MAX_RETRIES ]]; then
			if [[ $attempt -ge 3 ]]; then
				warn "Download failed (attempt $attempt/$MAX_RETRIES). Retrying in ${delay}s..."
			fi
			sleep "$delay"
			delay=$((delay * 2))
			attempt=$((attempt + 1))
		else
			error "Download failed after $MAX_RETRIES attempts. URL: $url"
		fi
	done
}

# Extract a single string field from a small registry JSON document.
#   $1 = json file, $2 = jq filter, $3 = fallback flat key name
json_field() {
	local file="$1" filter="$2" key="$3"
	if [[ -n "$JQ" ]]; then
		"$JQ" -r "${filter} // empty" "$file" 2>/dev/null || true
	else
		grep -o "\"${key}\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$file" \
			| head -1 \
			| sed 's/.*:[[:space:]]*"\([^"]*\)"/\1/'
	fi
}

# Set VERSION from the "version" field of a JSON document.
#   $1 = url, $2 = what is being resolved, for messages
fetch_latest_version() {
	local url="$1" source="$2"
	local tmp_json
	tmp_json=$(mktemp)

	log "Resolving ${source}..."
	downloader "$url" "$tmp_json"
	VERSION=$(json_field "$tmp_json" '.version' 'version')
	rm -f "$tmp_json"

	if [[ -z "$VERSION" ]]; then
		error "Failed to resolve ${source} from ${url}"
	fi
	log "Latest version: ${LIGHT_GREEN}${VERSION}${NC}"
}

# Resolve the per-platform tarball URL + SRI integrity for VERSION/PLATFORM_TAG.
fetch_platform_manifest() {
	local pkg_version="${VERSION}-${PLATFORM_TAG}"
	local manifest_url="${NPM_REGISTRY}/${NPM_PKG_ENC}/${pkg_version}?t=$(date +%s)"
	local tmp_manifest
	tmp_manifest=$(mktemp)

	log "Resolving platform package ${NPM_PKG}@${pkg_version}..."
	downloader "$manifest_url" "$tmp_manifest"

	TARBALL_URL=$(json_field "$tmp_manifest" '.dist.tarball' 'tarball')
	TARBALL_INTEGRITY=$(json_field "$tmp_manifest" '.dist.integrity' 'integrity')
	rm -f "$tmp_manifest"

	if [[ -z "$TARBALL_URL" ]]; then
		error "Could not resolve a tarball for ${NPM_PKG}@${pkg_version}. This platform may not be published for this release."
	fi
}

# Resolve the GitHub release to install and point BASE_URL at its files. Only
# metadata.json is read through releases/latest; everything after it comes from
# that version's own tag, so a release published mid-install cannot mix files.
resolve_github_release() {
	if [[ -z "$VERSION" ]]; then
		fetch_latest_version "${BASE_URL:-${GITHUB_RELEASES}/latest/download}/metadata.json" "the latest release"
	else
		log "Using pinned version: ${LIGHT_GREEN}${VERSION}${NC} (VIGOLIUM_VERSION override)"
	fi

	BASE_URL="${BASE_URL:-${GITHUB_RELEASES}/download/v${VERSION#v}}"
	TARBALL_FILENAME="vigolium_${VERSION#v}_${PLATFORM}.tar.gz"
	TARBALL_URL="${BASE_URL}/${TARBALL_FILENAME}"
}

# Verify checksums.txt against its minisign signature when a release key is
# configured and `minisign` is installed. The trusted comment must name the
# version being installed, so an older signed checksums.txt cannot stand in.
# Any failure, including a missing .minisig, aborts the install.
verify_checksums_signature() {
	local checksums_file="$1"

	if ! command_exists minisign; then
		warn "minisign not found; checksums.txt signature not verified (install minisign to verify releases end to end)"
		return 0
	fi

	local sig_file="${checksums_file}.minisig"
	log "Verifying checksums.txt signature (minisign)..."
	downloader "${BASE_URL}/checksums.txt.minisig" "$sig_file"

	local trusted=""
	if ! trusted=$(minisign -V -Q -P "$MINISIGN_PUBKEY" -m "$checksums_file" -x "$sig_file" 2>/dev/null); then
		rm -f "$sig_file"
		error "checksums.txt signature verification failed; refusing to install"
	fi
	rm -f "$sig_file"
	case " ${trusted} " in
		*" v${VERSION#v} "* | *" ${VERSION#v} "*) ;;
		*) error "checksums.txt is signed for '${trusted}', not ${VERSION}; refusing to install" ;;
	esac
	success "checksums.txt signature verified"
}

fetch_release_checksum() {
	local checksum_url="${BASE_URL}/checksums.txt"
	local tmp_checksums
	tmp_checksums=$(mktemp)

	log "Fetching checksums.txt..."
	downloader "$checksum_url" "$tmp_checksums"
	verify_checksums_signature "$tmp_checksums"

	TARBALL_SHA256=$(grep -E "[[:space:]]${TARBALL_FILENAME}\$" "$tmp_checksums" \
		| awk '{print $1}' \
		| head -1)
	rm -f "$tmp_checksums"

	if [[ -z "$TARBALL_SHA256" ]]; then
		error "Checksum for ${TARBALL_FILENAME} not found in checksums.txt"
	fi
}

# Verify the tarball against the registry's dist.integrity (SRI). Only the
# sha512 entry counts; a manifest without one is refused, never skipped.
verify_integrity() {
	local file="$1"
	local integrity="$2"

	local token=""
	local entry
	for entry in $integrity; do
		if [[ "$entry" == sha512-* ]]; then
			token="${entry#sha512-}"
			break
		fi
	done
	if [[ -z "$token" ]]; then
		error "Registry did not provide a sha512 integrity digest for this package; refusing to install unverified"
	fi

	log "Verifying integrity (SHA-512)..."

	local expected_checksum actual_checksum
	expected_checksum=$(printf '%s' "$token" | $B64_DECODE 2>/dev/null | od -An -vtx1 | tr -d ' \n' || true)
	actual_checksum=$(sha_hex 512 "$file")

	if [[ ${#expected_checksum} -ne 128 || "$actual_checksum" != "$expected_checksum" ]]; then
		error "Integrity verification failed!\nExpected: sha512-${token}\nActual (hex): $actual_checksum"
	fi

	success "Integrity verified"
}

verify_checksum() {
	local file="$1"
	local expected_checksum="$2"

	log "Verifying checksum (SHA-256)..."

	local actual_checksum
	actual_checksum=$(sha_hex 256 "$file")

	if [[ "$actual_checksum" != "$expected_checksum" ]]; then
		error "Checksum verification failed!\nExpected: $expected_checksum\nActual: $actual_checksum"
	fi

	success "Checksum verified"
}

# Print the version, build and commit a vigolium binary reports.
#   $1 = binary, $2 = heading, $3 = color
show_binary_info() {
	local info line
	info=$("$1" version 2>/dev/null | grep -E 'Version:|Build:|Commit:' || true)
	if [[ -n "$info" ]]; then
		log "$2"
		while IFS= read -r line; do
			echo -e "  ${3}${line}${NC}"
		done <<< "$info"
	fi
}

# Check for existing vigolium installation
check_existing_installation() {
	local binary_path="$BIN_DIR/vigolium"
	local existing_binary=""

	# Check in BIN_DIR first
	if [[ -x "$binary_path" ]]; then
		existing_binary="$binary_path"
	# Also check if vigolium is in PATH (might be installed elsewhere)
	elif command_exists vigolium; then
		existing_binary=$(command -v vigolium)
	fi

	if [[ -n "$existing_binary" ]]; then
		warn "Detected existing vigolium installation at $existing_binary"

		show_binary_info "$existing_binary" "Existing binary info:" "$YELLOW"
		log "Will replace with the new version..."
	fi
}

# Download TARBALL_URL, verify it, unpack it and print the path of one file in it.
#   $1 = verify function, $2 = expected digest, $3 = file name to find
fetch_from_tarball() {
	local verify="$1" digest="$2" name="$3"

	rm -rf "$EXTRACT_DIR" "$STAGED_BINARY"
	mkdir -p "$EXTRACT_DIR" "$BIN_DIR" || error "Could not create $EXTRACT_DIR and $BIN_DIR"

	log "Downloading vigolium ${LIGHT_GREEN}${VERSION}${NC} (${PLATFORM})..."
	downloader "$TARBALL_URL" "$TARBALL_PATH" 1
	"$verify" "$TARBALL_PATH" "$digest"

	log "Extracting tarball..."
	tar -xzf "$TARBALL_PATH" -C "$EXTRACT_DIR" || error "Could not extract $TARBALL_PATH"

	local path
	path=$(find "$EXTRACT_DIR" -type f -name "$name" -print 2>/dev/null | head -1)
	if [[ -z "$path" ]]; then
		error "Could not find '$name' in the tarball"
	fi
	echo "$path"
}

# Move STAGED_BINARY into place, clean up and show what was installed.
#
# The binary is staged beside its target, then renamed over it. Writing to the
# target directly fails with ETXTBSY while vigolium is running; rename(2) only
# swaps the directory entry, so a running process keeps its old inode.
activate_binary() {
	local binary_path="$BIN_DIR/vigolium"

	chmod +x "$STAGED_BINARY" && mv "$STAGED_BINARY" "$binary_path" || error "Could not install $binary_path"

	rm -f "$TARBALL_PATH"
	rm -rf "$EXTRACT_DIR"

	success "Vigolium CLI binary installed to ${LIGHT_GREEN}${binary_path}${NC}"
	show_binary_info "$binary_path" "Installed binary info:" "$LIGHT_GREEN"
}

# The two installers below run with errexit off (they are called from `if`), so
# every step that can fail has to stop the install itself.

# Install the binary from the per-platform npm package.
install_from_npm() {
	find_base64_decoder
	fetch_latest_version "${NPM_REGISTRY}/${NPM_PKG_ENC}/${NPM_DIST_TAG}?t=$(date +%s)" "${NPM_PKG}@${NPM_DIST_TAG} on npm"
	PLATFORM_TAG=$(npm_platform_tag "$PLATFORM") || exit 1
	fetch_platform_manifest

	# The package ships the binary gzipped at package/vendor/<tag>/vigolium.gz.
	local gz_path
	gz_path=$(fetch_from_tarball verify_integrity "$TARBALL_INTEGRITY" vigolium.gz) || exit 1
	log "Decompressing binary..."
	gzip -dc "$gz_path" > "$STAGED_BINARY" || error "Could not decompress $gz_path"
	activate_binary
}

# Install the binary from the latest (or pinned) GitHub release archive.
install_from_github() {
	resolve_github_release
	fetch_release_checksum

	local extracted_binary
	extracted_binary=$(fetch_from_tarball verify_checksum "$TARBALL_SHA256" vigolium) || exit 1
	mv "$extracted_binary" "$STAGED_BINARY" || error "Could not stage $STAGED_BINARY"
	activate_binary
}

# Update PATH in shell profile
update_shell_profile() {
	# Detect shell from $SHELL or default
	local default_shell="bash"
	if [[ "$(uname -s)" == "Darwin" ]]; then
		default_shell="zsh"
	fi

	local shell_name
	shell_name=$(basename "${SHELL:-$default_shell}")

	local shell_profiles=()
	local refresh_command=""

	case "$shell_name" in
		zsh)
			shell_profiles=("$HOME/.zshrc")
			refresh_command="exec \$SHELL"
			;;
		bash)
			# Add to both .bashrc (interactive) and .bash_profile (login shells)
			[[ -f "$HOME/.bashrc" ]] && shell_profiles+=("$HOME/.bashrc")
			[[ -f "$HOME/.bash_profile" ]] && shell_profiles+=("$HOME/.bash_profile")
			# If neither exists, create .bashrc
			[[ ${#shell_profiles[@]} -eq 0 ]] && shell_profiles=("$HOME/.bashrc")
			refresh_command="source ~/.bashrc"
			;;
		fish)
			shell_profiles=("$HOME/.config/fish/config.fish")
			refresh_command="source ~/.config/fish/config.fish"
			;;
		*)
			warn "Unknown shell: $shell_name"
			warn "Please add $BIN_DIR to your PATH manually:"
			echo "  export PATH=\"$BIN_DIR:\$PATH\""
			return
			;;
	esac

	local updated=0
	for shell_profile in "${shell_profiles[@]}"; do
		# Check if PATH is already updated
		if [[ -f "$shell_profile" ]] && grep -q "$BIN_DIR" "$shell_profile" 2>/dev/null; then
			log "PATH already configured in $shell_profile"
			continue
		fi

		# Create config file if it doesn't exist
		if [[ ! -f "$shell_profile" ]]; then
			mkdir -p "$(dirname "$shell_profile")"
			touch "$shell_profile"
		fi

		# Add to PATH
		{
			echo ""
			echo "# Vigolium CLI"
			echo "export PATH=\"$BIN_DIR:\$PATH\""
		} >> "$shell_profile"

		success "Added ${LIGHT_GREEN}${BIN_DIR}${NC} to PATH in ${LIGHT_GREEN}${shell_profile}${NC}"
		updated=1
	done

	if [[ $updated -eq 1 ]]; then
		echo ""
		log "To activate the PATH, run:"
		echo -e "  ${LIGHT_GREEN}${refresh_command}${NC}"
	fi
}

# Main installation
main() {
	log "Starting Vigolium CLI installation..."

	check_prereqs
	PLATFORM=$(detect_platform) || exit 1
	log "Detected platform: ${PLATFORM}"

	# Check if BIN_DIR was already in PATH before installation
	local bin_dir_was_in_path=0
	if echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
		bin_dir_was_in_path=1
	fi

	check_existing_installation

	# Each source runs in a subshell, so a fatal `error` in the npm install ends
	# only that attempt and the GitHub install still gets its turn.
	case "$INSTALL_MODE" in
		npm)
			if ! ( install_from_npm ); then
				warn "npm install failed; falling back to the latest GitHub release"
				INSTALL_MODE="github"
			fi
			;;
		github | cdn) INSTALL_MODE="github" ;; # cdn: the old name for the non-npm source
		*)
			error "Unsupported VIGOLIUM_INSTALL_MODE: $INSTALL_MODE (use npm or github)"
			;;
	esac
	if [[ "$INSTALL_MODE" == "github" ]] && ! ( install_from_github ); then
		error "Installation failed. Download a release manually from ${GITHUB_RELEASES}/latest"
	fi

	# Update shell profile
	update_shell_profile

	# Make binary available immediately in this shell session
	export PATH="$BIN_DIR:$PATH"

	echo ""
	success "Vigolium CLI installed successfully!"
	if [[ $bin_dir_was_in_path -eq 0 ]]; then
		warn "${LIGHT_GREEN}${BIN_DIR}${NC} was not in your PATH before this installation"
		log "Run this to use vigolium immediately without restarting your shell:"
		echo -e "  ${LIGHT_GREEN}export PATH=\"$BIN_DIR:\$PATH\" && vigolium doctor${NC}"
	else
		log "Run ${LIGHT_GREEN}vigolium doctor${NC} to validate your setup"
	fi

	echo ""
	log "Visit ${LIGHT_GREEN}https://docs.vigolium.com${NC} for more details"
	log "Or check out the cloud version at ${LIGHT_GREEN}https://demo.vigolium.com${NC}"
}

main "$@"
