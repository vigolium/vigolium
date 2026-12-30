#!/usr/bin/env bash
set -euo pipefail

# Vigolium CLI Installation Script
# By default, resolves the latest @vigolium/vigolium release from the npm
# registry and downloads the matching per-platform tarball (no npm/node
# required). When INSTALL_MODE is stamped to "cdn" by `make public-release`
# or VIGOLIUM_INSTALL_MODE=cdn is set, it installs from the public CDN release
# artifacts.

# Configuration
VIGOLIUM_HOME="${VIGOLIUM_HOME:-$HOME/.vigolium}"
BIN_DIR="$HOME/.local/bin"
INSTALL_MODE="${VIGOLIUM_INSTALL_MODE:-npm}"
BASE_URL="https://cdn.vigolium.com/vigolium-release"
BASE_URL="${VIGOLIUM_INSTALL_BASE_URL:-$BASE_URL}"
NPM_REGISTRY="${VIGOLIUM_NPM_REGISTRY:-https://registry.npmjs.org}"
NPM_PKG="@vigolium/vigolium"
NPM_PKG_ENC="@vigolium%2Fvigolium"   # URL-encoded scoped name
NPM_DIST_TAG="${VIGOLIUM_NPM_TAG:-latest}"  # which dist-tag to install
VERSION="${VIGOLIUM_VERSION:-}"  # npm base version or CDN metadata version
PLATFORM_TAG=""   # npm platform tag, e.g. darwin-arm64
TARBALL_URL=""    # resolved per-platform tarball URL
TARBALL_FILENAME=""
TARBALL_INTEGRITY="" # dist.integrity (SRI sha512) from the registry
TARBALL_SHA256="" # sha256 from CDN checksums.txt

# Release signing key (minisign) for CDN installs: checksums.txt is signed by
# `make release-sign` and its signature is checked when `minisign` is on PATH.
# Release signing public key (PUBLIC by design, safe to publish: it only verifies
# signatures). It is the second line of vigolium.pub, the same key as
# slot 0 of pkg/selfupdate/keys.go. If empty, the signature check is skipped
# (the sha256 check against checksums.txt still runs and still fails closed).
MINISIGN_PUBKEY="RWRFygL+4hNxGBX7o1N8ye9P76suTEmA/5TAoowxAPqN10HTS7maI6cQ"
MINISIGN_PUBKEY="${VIGOLIUM_MINISIGN_PUBKEY:-$MINISIGN_PUBKEY}"

# Retry configuration
MAX_RETRIES=6
INITIAL_RETRY_DELAY=2  # seconds

# Fallback CDN installer — used if the primary npm-based install fails for any
# reason (registry unreachable, platform package missing, download failure, …).
# Set VIGOLIUM_FROM_CDN_FALLBACK=1 to disable, and to prevent recursion when
# this very script is the one served from the CDN.
CDN_INSTALL_URL="${VIGOLIUM_CDN_INSTALL_URL:-https://cdn.vigolium.com/vigolium-release/install.sh}"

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
	rm -f "$VIGOLIUM_HOME/vigolium-install-"* 2>/dev/null || true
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
SHA512_CMD=""
SHA256_CMD=""
B64_DECODE=""

# Check all prerequisite commands upfront
check_prereqs() {
	for cmd in uname mktemp chmod mkdir rm mv tar grep awk cut head sed basename touch find gzip; do
		need_cmd "$cmd"
	done

	# npm tarballs are verified against the registry's dist.integrity, an SRI
	# "sha512-<base64>" digest (dist.shasum is SHA-1, too weak to rely on).
	if command_exists shasum; then
		SHA512_CMD="shasum -a 512"
	elif command_exists sha512sum; then
		SHA512_CMD="sha512sum"
	elif [[ "$INSTALL_MODE" != "cdn" ]]; then
		error "need 'shasum' or 'sha512sum' (command not found)"
	fi
	if printf 'QQ==' | base64 --decode >/dev/null 2>&1; then
		B64_DECODE="base64 --decode"
	elif printf 'QQ==' | base64 -d >/dev/null 2>&1; then
		B64_DECODE="base64 -d"
	elif printf 'QQ==' | base64 -D >/dev/null 2>&1; then
		B64_DECODE="base64 -D"
	elif command_exists openssl; then
		B64_DECODE="openssl base64 -d -A"
	elif [[ "$INSTALL_MODE" != "cdn" ]]; then
		error "need 'base64' or 'openssl' to check the npm integrity digest (command not found)"
	fi
	need_cmd od

	# CDN release artifacts are verified against checksums.txt SHA-256 values.
	if command_exists shasum; then
		SHA256_CMD="shasum -a 256"
	elif command_exists sha256sum; then
		SHA256_CMD="sha256sum"
	elif [[ "$INSTALL_MODE" == "cdn" ]]; then
		error "need 'shasum' or 'sha256sum' (command not found)"
	fi

	# jq is optional: used when present for robust JSON parsing, otherwise a
	# grep/sed fallback handles the small flat registry documents we fetch.
	if command_exists jq; then
		JQ="$(command -v jq)"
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

cache_busted_url() {
	local url="$1"
	local key="${2:-}"

	if [[ -z "$key" ]]; then
		key="$(date +%s)"
	fi

	if [[ "$url" == *\?* ]]; then
		echo "${url}&cache_key=${key}"
	else
		echo "${url}?cache_key=${key}"
	fi
}

# Resolve the base version that the requested dist-tag points to.
fetch_latest_version() {
	local tag="$1"
	local manifest_url="${NPM_REGISTRY}/${NPM_PKG_ENC}/${tag}?t=$(date +%s)"
	local tmp_manifest
	tmp_manifest=$(mktemp)

	log "Resolving ${NPM_PKG}@${tag} from npm registry..."
	downloader "$manifest_url" "$tmp_manifest"

	VERSION=$(json_field "$tmp_manifest" '.version' 'version')
	rm -f "$tmp_manifest"

	if [[ -z "$VERSION" ]]; then
		return 1
	fi

	log "Latest version: ${LIGHT_GREEN}${VERSION}${NC}"
	return 0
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

# Resolve the latest public CDN version from metadata.json. The public release
# Makefile writes a leading-v version here, matching pkg/cli/version.go.
resolve_cdn_version() {
	if [[ -n "$VERSION" ]]; then
		log "Using pinned version: ${LIGHT_GREEN}${VERSION}${NC} (VIGOLIUM_VERSION override)"
		return 0
	fi

	local manifest_url="${BASE_URL}/metadata.json?t=$(date +%s)"
	local tmp_manifest
	tmp_manifest=$(mktemp)

	log "Resolving latest public release from ${BASE_URL}/metadata.json..."
	downloader "$manifest_url" "$tmp_manifest"

	VERSION=$(json_field "$tmp_manifest" '.version' 'version')
	rm -f "$tmp_manifest"

	if [[ -z "$VERSION" ]]; then
		error "Failed to resolve latest public release from ${BASE_URL}/metadata.json"
	fi

	log "Latest public release: ${LIGHT_GREEN}${VERSION}${NC}"
}

build_cdn_tarball_url() {
	local ver_no_v="${VERSION#v}"
	TARBALL_FILENAME="vigolium_${ver_no_v}_${PLATFORM_TAG}.tar.gz"
	TARBALL_URL="${BASE_URL}/${TARBALL_FILENAME}"
}

# Verify checksums.txt against its minisign signature when a release key is
# configured and `minisign` is installed. The trusted comment must name the
# version being installed, so an older signed checksums.txt cannot stand in.
# Any failure, including a missing .minisig, aborts the install.
verify_checksums_signature() {
	local checksums_file="$1"

	if [[ -z "$MINISIGN_PUBKEY" ]]; then
		return 0
	fi
	if ! command_exists minisign; then
		warn "minisign not found; checksums.txt signature not verified (install minisign to verify releases end to end)"
		return 0
	fi

	local sig_file="${checksums_file}.minisig"
	log "Verifying checksums.txt signature (minisign)..."
	downloader "${BASE_URL}/checksums.txt.minisig?t=$(date +%s)" "$sig_file"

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

fetch_cdn_checksum() {
	local checksum_url="${BASE_URL}/checksums.txt?t=$(date +%s)"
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

# Download file with progress
download_file() {
	local url="$1"
	local output_file="$2"
	local version="${3:-}"

	if [[ -n "$version" ]]; then
		log "Downloading $(basename "$output_file") (${LIGHT_GREEN}${version}${NC})..."
	else
		log "Downloading $(basename "$output_file")..."
	fi

	# Use secure temporary file
	local temp_file
	temp_file=$(mktemp "$(dirname "$output_file")/tmp.XXXXXX")

	# Download to temp file first, then atomic move. The tarball is the large
	# download, so show a progress bar — other callers (the small registry
	# JSON manifests) keep using the default silent mode of downloader.
	downloader "$url" "$temp_file" 1
	mv "$temp_file" "$output_file"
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
	actual_checksum=$($SHA512_CMD "$file" | cut -d' ' -f1)

	if [[ ${#expected_checksum} -ne 128 || "$actual_checksum" != "$expected_checksum" ]]; then
		error "Integrity verification failed!\nExpected: sha512-${token}\nActual (hex): $actual_checksum"
	fi

	success "Integrity verified"
}

verify_cdn_checksum() {
	local file="$1"
	local expected_checksum="$2"

	if [[ -z "$expected_checksum" ]]; then
		error "No SHA-256 checksum available for ${TARBALL_FILENAME}"
	fi

	log "Verifying checksum (SHA-256)..."

	local actual_checksum
	actual_checksum=$($SHA256_CMD "$file" | cut -d' ' -f1)

	if [[ "$actual_checksum" != "$expected_checksum" ]]; then
		error "Checksum verification failed!\nExpected: $expected_checksum\nActual: $actual_checksum"
	fi

	success "Checksum verified"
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

		# Try to get current version info
		local version_output
		version_output=$("$existing_binary" version 2>/dev/null || true)
		if [[ -n "$version_output" ]]; then
			local old_version old_build old_commit
			old_version=$(echo "$version_output" | grep 'Version:' || true)
			old_build=$(echo "$version_output" | grep 'Build:' || true)
			old_commit=$(echo "$version_output" | grep 'Commit:' || true)
			if [[ -n "$old_version" || -n "$old_build" || -n "$old_commit" ]]; then
				log "Existing binary info:"
				[[ -n "$old_version" ]] && echo -e "  ${YELLOW}${old_version}${NC}"
				[[ -n "$old_build" ]] && echo -e "  ${YELLOW}${old_build}${NC}"
				[[ -n "$old_commit" ]] && echo -e "  ${YELLOW}${old_commit}${NC}"
			fi
		fi

		log "Will replace with the new version..."
	fi
}

# Install Vigolium CLI binary from the resolved npm tarball
install_vigolium_binary() {
	local binary_name="vigolium"

	# Check for existing installation before proceeding
	check_existing_installation

	# Resolve the per-platform tarball + checksum from the registry
	fetch_platform_manifest

	log "Installing version: ${LIGHT_GREEN}${VERSION}${NC} (${PLATFORM_TAG})"

	local tarball_path="$VIGOLIUM_HOME/vigolium-install-tarball.tgz"
	local extract_dir="$VIGOLIUM_HOME/vigolium-install-extract"

	# Ensure directories exist
	mkdir -p "$VIGOLIUM_HOME"
	mkdir -p "$BIN_DIR"
	rm -rf "$extract_dir"
	mkdir -p "$extract_dir"

	# Download tarball
	download_file "$TARBALL_URL" "$tarball_path" "$VERSION"

	# Verify against the registry's dist.integrity (sha512)
	verify_integrity "$tarball_path" "$TARBALL_INTEGRITY"

	# Extract tarball (npm tarballs nest everything under package/)
	log "Extracting tarball..."
	tar -xzf "$tarball_path" -C "$extract_dir"

	# The npm platform package ships the binary gzipped at
	# package/vendor/<tag>/vigolium.gz — decompress it into BIN_DIR.
	local binary_path="$BIN_DIR/$binary_name"
	local gz_path
	gz_path=$(find "$extract_dir" -type f -name "${binary_name}.gz" -print 2>/dev/null | head -1)
	if [[ -z "$gz_path" ]]; then
		error "Could not find '${binary_name}.gz' in the npm tarball"
	fi

	# Stage the new binary on the same filesystem as the target, then atomic
	# rename. Writing directly to $binary_path would fail with ETXTBSY when
	# `vigolium update` runs the installer — the parent vigolium process
	# still has the executable mapped, and the kernel forbids overwriting
	# the in-use binary. rename(2) only swaps the directory entry, so the
	# running process keeps using the old (now unlinked) inode.
	local staged="${binary_path}.new"
	rm -f "$staged"
	log "Decompressing binary..."
	gzip -dc "$gz_path" > "$staged"
	chmod +x "$staged"
	mv "$staged" "$binary_path"

	# Clean up
	rm -f "$tarball_path"
	rm -rf "$extract_dir"

	success "Vigolium CLI binary installed to ${LIGHT_GREEN}${binary_path}${NC}"

	# Show build info from the installed binary
	local version_output
	version_output=$("$binary_path" version 2>/dev/null || true)
	if [[ -n "$version_output" ]]; then
		local build_info commit_info
		build_info=$(echo "$version_output" | grep 'Build:' || true)
		commit_info=$(echo "$version_output" | grep 'Commit:' || true)
		if [[ -n "$build_info" || -n "$commit_info" ]]; then
			log "Installed binary info:"
			[[ -n "$build_info" ]] && echo -e "  ${LIGHT_GREEN}${build_info}${NC}"
			[[ -n "$commit_info" ]] && echo -e "  ${LIGHT_GREEN}${commit_info}${NC}"
		fi
	fi
}

# Install Vigolium CLI binary from the public CDN tarball produced by
# `make public-release`.
install_vigolium_binary_from_cdn() {
	local binary_name="vigolium"

	check_existing_installation

	build_cdn_tarball_url
	fetch_cdn_checksum

	log "Installing version: ${LIGHT_GREEN}${VERSION}${NC} (${PLATFORM_TAG})"

	local tarball_path="$VIGOLIUM_HOME/vigolium-install-tarball.tgz"
	local extract_dir="$VIGOLIUM_HOME/vigolium-install-extract"

	mkdir -p "$VIGOLIUM_HOME"
	mkdir -p "$BIN_DIR"
	rm -rf "$extract_dir"
	mkdir -p "$extract_dir"

	download_file "$(cache_busted_url "$TARBALL_URL" "$TARBALL_SHA256")" "$tarball_path" "$VERSION"
	verify_cdn_checksum "$tarball_path" "$TARBALL_SHA256"

	log "Extracting tarball..."
	tar -xzf "$tarball_path" -C "$extract_dir"

	local binary_path="$BIN_DIR/$binary_name"
	local extracted_binary
	extracted_binary=$(find "$extract_dir" -type f -name "${binary_name}" -print 2>/dev/null | head -1)
	if [[ -z "$extracted_binary" ]]; then
		error "Could not find '${binary_name}' binary in the tarball"
	fi

	local staged="${binary_path}.new"
	rm -f "$staged"
	mv "$extracted_binary" "$staged"
	chmod +x "$staged"
	mv "$staged" "$binary_path"

	rm -f "$tarball_path"
	rm -rf "$extract_dir"

	success "Vigolium CLI binary installed to ${LIGHT_GREEN}${binary_path}${NC}"

	local version_output
	version_output=$("$binary_path" version 2>/dev/null || true)
	if [[ -n "$version_output" ]]; then
		local build_info commit_info
		build_info=$(echo "$version_output" | grep 'Build:' || true)
		commit_info=$(echo "$version_output" | grep 'Commit:' || true)
		if [[ -n "$build_info" || -n "$commit_info" ]]; then
			log "Installed binary info:"
			[[ -n "$build_info" ]] && echo -e "  ${LIGHT_GREEN}${build_info}${NC}"
			[[ -n "$commit_info" ]] && echo -e "  ${LIGHT_GREEN}${commit_info}${NC}"
		fi
	fi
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

# Fall back to the CDN-hosted installer when the npm-based path fails. Skipped
# if we are already running as the CDN fallback (env-guard prevents recursion).
fallback_to_cdn() {
	if [[ "${VIGOLIUM_FROM_CDN_FALLBACK:-0}" == "1" ]]; then
		error "CDN fallback installer also failed. Please install manually from https://github.com/vigolium/vigolium#install"
	fi

	warn "Primary install failed; falling back to CDN installer at ${CDN_INSTALL_URL}"

	local installer_tmp
	installer_tmp=$(mktemp) || error "Failed to create temp file for CDN installer"

	local fetched=0
	if command_exists curl; then
		if curl -fsSL "$CDN_INSTALL_URL" -o "$installer_tmp"; then
			fetched=1
		fi
	fi
	if [[ $fetched -eq 0 ]] && command_exists wget; then
		if wget -qO "$installer_tmp" "$CDN_INSTALL_URL"; then
			fetched=1
		fi
	fi

	if [[ $fetched -eq 0 ]]; then
		rm -f "$installer_tmp"
		error "Failed to download CDN installer from $CDN_INSTALL_URL"
	fi

	log "Running CDN installer..."
	VIGOLIUM_FROM_CDN_FALLBACK=1 VIGOLIUM_INSTALL_MODE=cdn VIGOLIUM_INSTALL_BASE_URL="$BASE_URL" bash "$installer_tmp"
	local rc=$?
	rm -f "$installer_tmp"
	exit $rc
}

main_cdn() {
	log "Starting Vigolium CLI public CDN installation..."
	log "Source: ${LIGHT_GREEN}${BASE_URL}${NC}"

	check_prereqs
	resolve_cdn_version

	local platform
	platform=$(detect_platform)
	PLATFORM_TAG="$platform"
	log "Detected platform: ${PLATFORM_TAG}"

	local bin_dir_was_in_path=0
	if echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
		bin_dir_was_in_path=1
	fi

	install_vigolium_binary_from_cdn
	update_shell_profile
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
	log "Or check out the cloud version at ${LIGHT_GREEN}https://console.vigolium.com${NC}"
}

# Main installation
main() {
	case "$INSTALL_MODE" in
		cdn)
			main_cdn "$@"
			return
			;;
		npm | "")
			;;
		*)
			error "Unsupported VIGOLIUM_INSTALL_MODE: $INSTALL_MODE"
			;;
	esac

	log "Starting Vigolium CLI installation..."

	# Check prerequisites
	check_prereqs

	# Resolve the base version from the requested npm dist-tag
	if ! fetch_latest_version "$NPM_DIST_TAG"; then
		error "Failed to resolve ${NPM_PKG}@${NPM_DIST_TAG} from the npm registry"
	fi

	# Detect platform and map to the npm platform tag
	local platform
	platform=$(detect_platform)
	PLATFORM_TAG=$(npm_platform_tag "$platform")
	log "Detected platform: $platform (npm: $PLATFORM_TAG)"

	# Check if BIN_DIR was already in PATH before installation
	local bin_dir_was_in_path=0
	if echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
		bin_dir_was_in_path=1
	fi

	# Install binary
	install_vigolium_binary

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
	log "Or check out the cloud version at ${LIGHT_GREEN}https://console.vigolium.com${NC}"
}

# Run the install in a subshell so a fatal `error` exit doesn't kill us —
# we want to catch any failure and fall back to the CDN installer.
if ! ( main "$@" ); then
	fallback_to_cdn
fi
