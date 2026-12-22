#!/usr/bin/env bash
set -euo pipefail

PACKAGES_DIR=""
OUTPUT_DIR=""
EXISTING_DIR=""
GPG_KEY_ID=""
GPG_PASSPHRASE_ENV="GPG_PASSPHRASE"
APT_ONLY=false
UNSIGNED=false

usage() {
  cat <<'EOF'
Usage: build-pkg-repo.sh --packages-dir <dir> --output-dir <dir> [options]

Builds a GPG-signed static APT (Debian/Ubuntu) and DNF/YUM (RPM) package
repository tree suitable for GitHub Pages (apt/, rpm/, gpg.asc).

Options:
  --packages-dir <dir>       Directory containing *.deb / *.rpm packages (required)
  --output-dir <dir>         Target repository webroot directory (required)
  --existing-dir <dir>       Optional existing webroot to preserve prior versions
  --gpg-key-id <id>          GPG key ID or fingerprint (auto-detected if single key)
  --gpg-passphrase-env <var> Env var name containing GPG passphrase (default: GPG_PASSPHRASE)
  --apt-only                 Build only APT repository metadata (skip createrepo_c/rpmsign)
  --unsigned                 Allow unsigned output (for offline/smoke checks only)
  -h, --help                 Show this help text
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --packages-dir) PACKAGES_DIR="${2:-}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:-}"; shift 2 ;;
    --existing-dir) EXISTING_DIR="${2:-}"; shift 2 ;;
    --gpg-key-id) GPG_KEY_ID="${2:-}"; shift 2 ;;
    --gpg-passphrase-env) GPG_PASSPHRASE_ENV="${2:-}"; shift 2 ;;
    --apt-only) APT_ONLY=true; shift ;;
    --unsigned) UNSIGNED=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

if [ -z "$PACKAGES_DIR" ] || [ -z "$OUTPUT_DIR" ]; then
  echo "ERROR: --packages-dir and --output-dir are required" >&2
  usage
  exit 2
fi
if [ ! -d "$PACKAGES_DIR" ]; then
  echo "ERROR: packages directory does not exist: $PACKAGES_DIR" >&2
  exit 1
fi

# Resolve paths to absolute so subsequent subshell `cd` calls work with relative args.
PACKAGES_DIR="$(cd "$PACKAGES_DIR" && pwd -P)"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd -P)"
if [ -n "$EXISTING_DIR" ] && [ -d "$EXISTING_DIR" ]; then
  EXISTING_DIR="$(cd "$EXISTING_DIR" && pwd -P)"
fi

for cmd in dpkg-scanpackages apt-ftparchive gzip; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required tool not found: $cmd" >&2
    exit 1
  fi
done
if [ "$APT_ONLY" = "false" ]; then
  for cmd in createrepo_c; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "ERROR: required RPM tool not found: $cmd (or pass --apt-only)" >&2
      exit 1
    fi
  done
fi
if [ "$UNSIGNED" = "false" ] && ! command -v gpg >/dev/null 2>&1; then
  echo "ERROR: gpg is required unless --unsigned is passed" >&2
  exit 1
fi

WORK_TMP="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

PASS_FILE=""
GPG_COMMON=(gpg --batch --yes --pinentry-mode loopback)
if [ "$UNSIGNED" = "false" ]; then
  if [ -z "$GPG_KEY_ID" ]; then
    GPG_KEY_ID="$(gpg --list-secret-keys --with-colons 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
  fi
  if [ -z "$GPG_KEY_ID" ]; then
    echo "ERROR: no secret GPG key found; import a key or pass --gpg-key-id / --unsigned" >&2
    exit 1
  fi
  PASS_VAL="${!GPG_PASSPHRASE_ENV:-}"
  if [ -n "$PASS_VAL" ]; then
    PASS_FILE="${WORK_TMP}/passphrase"
    umask 077
    printf '%s' "$PASS_VAL" > "$PASS_FILE"
    umask 022
    GPG_COMMON+=(--passphrase-file "$PASS_FILE")
  fi
  GPG_COMMON+=(--local-user "$GPG_KEY_ID")
fi

mkdir -p "${OUTPUT_DIR}/apt/pool/main"
mkdir -p "${OUTPUT_DIR}/apt/dists/stable/main/binary-amd64"
mkdir -p "${OUTPUT_DIR}/apt/dists/stable/main/binary-arm64"
mkdir -p "${OUTPUT_DIR}/rpm/x86_64" "${OUTPUT_DIR}/rpm/aarch64"

if [ -n "$EXISTING_DIR" ] && [ -d "$EXISTING_DIR" ]; then
  EXISTING_REAL="$(cd "$EXISTING_DIR" && pwd -P)"
  OUTPUT_REAL="$(cd "$OUTPUT_DIR" && pwd -P)"
  if [ "$EXISTING_REAL" != "$OUTPUT_REAL" ]; then
    if [ -d "${EXISTING_DIR}/apt/pool/main" ]; then
      find "${EXISTING_DIR}/apt/pool/main" -maxdepth 1 -type f -name '*.deb' -exec cp -n {} "${OUTPUT_DIR}/apt/pool/main/" \;
    fi
    for rarch in x86_64 aarch64; do
      if [ -d "${EXISTING_DIR}/rpm/${rarch}" ]; then
        find "${EXISTING_DIR}/rpm/${rarch}" -maxdepth 1 -type f -name '*.rpm' -exec cp -n {} "${OUTPUT_DIR}/rpm/${rarch}/" \;
      fi
    done
  fi
fi

# Copy newly built packages
find "$PACKAGES_DIR" -type f -name '*.deb' -exec cp -f {} "${OUTPUT_DIR}/apt/pool/main/" \;

NEW_RPMS=()
if [ "$APT_ONLY" = "false" ]; then
  while IFS= read -r -d '' rpmf; do
    base="$(basename "$rpmf")"
    case "$base" in
      *_amd64.rpm|*.x86_64.rpm)
        dest="${OUTPUT_DIR}/rpm/x86_64/${base}"
        cp -f "$rpmf" "$dest"
        NEW_RPMS+=("$dest")
        ;;
      *_arm64.rpm|*.aarch64.rpm)
        dest="${OUTPUT_DIR}/rpm/aarch64/${base}"
        cp -f "$rpmf" "$dest"
        NEW_RPMS+=("$dest")
        ;;
      *)
        echo "WARN: unrecognized RPM arch filename: $base (copying to x86_64)" >&2
        dest="${OUTPUT_DIR}/rpm/x86_64/${base}"
        cp -f "$rpmf" "$dest"
        NEW_RPMS+=("$dest")
        ;;
    esac
  done < <(find "$PACKAGES_DIR" -type f -name '*.rpm' -print0)
fi

# Export GPG public key
if [ "$UNSIGNED" = "false" ]; then
  "${GPG_COMMON[@]}" --armor --export "$GPG_KEY_ID" > "${OUTPUT_DIR}/gpg.asc"
fi

# Build APT metadata
echo "==> Generating APT repository metadata"
(
  cd "${OUTPUT_DIR}/apt"
  for arch in amd64 arm64; do
    mkdir -p "dists/stable/main/binary-${arch}"
    dpkg-scanpackages --arch "$arch" pool/main > "dists/stable/main/binary-${arch}/Packages"
    gzip -9c "dists/stable/main/binary-${arch}/Packages" > "dists/stable/main/binary-${arch}/Packages.gz"
  done

  cd dists/stable
  rm -f Release Release.gpg InRelease Release.tmp
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="beezy.dev" \
    -o APT::FTPArchive::Release::Label="Kleidi" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="Kleidi KMSv2 Provider Plugin APT Repository" \
    release . > "${WORK_TMP}/Release.tmp"
  mv "${WORK_TMP}/Release.tmp" Release

  if [ "$UNSIGNED" = "false" ]; then
    "${GPG_COMMON[@]}" --detach-sign --armor -o Release.gpg Release
    "${GPG_COMMON[@]}" --clearsign -o InRelease Release
  fi
)

# Build and sign RPM repository
if [ "$APT_ONLY" = "false" ]; then
  echo "==> Generating RPM repository metadata"
  if [ "$UNSIGNED" = "false" ] && [ "${#NEW_RPMS[@]}" -gt 0 ] && command -v rpmsign >/dev/null 2>&1; then
    GPG_BIN="$(command -v gpg)"
    GPG_WRAPPER="${WORK_TMP}/gpg-rpm-wrapper.sh"
    {
      printf '#!/usr/bin/env bash\n'
      if [ -n "$PASS_FILE" ]; then
        printf 'exec "%s" --batch --no-tty --pinentry-mode loopback --passphrase-file "%s" "$@"\n' "$GPG_BIN" "$PASS_FILE"
      else
        printf 'exec "%s" --batch --no-tty --pinentry-mode loopback "$@"\n' "$GPG_BIN"
      fi
    } > "$GPG_WRAPPER"
    chmod 0700 "$GPG_WRAPPER"
    for rpmf in "${NEW_RPMS[@]}"; do
      rpmsign --define "_signature gpg" \
        --define "_gpg_name ${GPG_KEY_ID}" \
        --define "__gpg ${GPG_WRAPPER}" \
        --addsign "$rpmf"
    done
  fi

  for rarch in x86_64 aarch64; do
    rdir="${OUTPUT_DIR}/rpm/${rarch}"
    mkdir -p "$rdir"
    createrepo_c --update "$rdir"
    if [ "$UNSIGNED" = "false" ]; then
      "${GPG_COMMON[@]}" --detach-sign --armor -o "${rdir}/repodata/repomd.xml.asc" "${rdir}/repodata/repomd.xml"
    fi
  done
fi

echo "==> Package repository built at ${OUTPUT_DIR}"
