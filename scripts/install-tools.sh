#!/usr/bin/env sh
# Install the optional external tools q wraps into ./bin. No sudo. Safe to re-run: pinned versions
# already installed are skipped, and nuclei templates are moved to the latest release.
#
#   scripts/install-tools.sh                 every tool + nuclei templates
#   scripts/install-tools.sh nuclei httpx    only the named tools
#   scripts/install-tools.sh --templates     only update nuclei templates
#   scripts/install-tools.sh --no-templates  skip the template update
#
# Q_NUCLEI_TEMPLATES=v10.5.4 pins the templates release instead of taking the latest.
# Every archive is checked against a sha256: tools against the values pinned below (copied from each
# project's *_checksums.txt), templates against the checksums file published with that release.
# To bump a tool, change its version and its four checksums.
set -eu

cd "$(dirname "$0")/.."
BIN="$PWD/bin"
TEMPLATES="$BIN/nuclei-templates"

# tool|version|url ({v} version, {os}, {arch})|os names: linux,darwin|arch names: amd64,arm64
TOOLS='
nuclei|3.11.1|https://github.com/projectdiscovery/nuclei/releases/download/v{v}/nuclei_{v}_{os}_{arch}.zip|linux,macOS|amd64,arm64
httpx|1.12.0|https://github.com/projectdiscovery/httpx/releases/download/v{v}/httpx_{v}_{os}_{arch}.zip|linux,macOS|amd64,arm64
subfinder|2.17.0|https://github.com/projectdiscovery/subfinder/releases/download/v{v}/subfinder_{v}_{os}_{arch}.zip|linux,macOS|amd64,arm64
gitleaks|8.30.1|https://github.com/gitleaks/gitleaks/releases/download/v{v}/gitleaks_{v}_{os}_{arch}.tar.gz|linux,darwin|x64,arm64
'

CHECKSUMS='
ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6  nuclei_3.11.1_linux_amd64.zip
8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07  nuclei_3.11.1_linux_arm64.zip
75c47ce11e9dbd4288a1c895ed85e3c4df9f4acb8237d6d178da6dccd1628f2a  nuclei_3.11.1_macOS_amd64.zip
7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0  nuclei_3.11.1_macOS_arm64.zip
9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76  httpx_1.12.0_linux_amd64.zip
fd7b123c1dfbc3d69f19f524e4eebcd6ec06b9a6cbd56813c76f11645197331e  httpx_1.12.0_linux_arm64.zip
16760b5e2122b66f57b9fbdb59f564b1181507c093d6a36066f40e5de38e8fa9  httpx_1.12.0_macOS_amd64.zip
21d60328b383dba8a9fe249ac76b12edda4ec2e52a9cb21876c0a79123675569  httpx_1.12.0_macOS_arm64.zip
a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37  subfinder_2.17.0_linux_amd64.zip
24913d49dddc1d3a5e99a4a7580da5be980959b9415b96f52c4f7f4124392190  subfinder_2.17.0_linux_arm64.zip
75bf5990b409c6fd1116c81cd64fbdfd2cfd5bfb1f43542035b42344cb9fdffa  subfinder_2.17.0_macOS_amd64.zip
012d6ff91ef932ac6d1a321fb5735cf1412168d163e6adbc6cbe5fc42fe03c3b  subfinder_2.17.0_macOS_arm64.zip
551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  gitleaks_8.30.1_linux_x64.tar.gz
e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080  gitleaks_8.30.1_linux_arm64.tar.gz
dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709  gitleaks_8.30.1_darwin_x64.tar.gz
b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5  gitleaks_8.30.1_darwin_arm64.tar.gz
'

die() {
  echo "install-tools: $*" >&2
  exit 1
}

case "$(uname -s)" in
  Linux) OSI=1 ;;
  Darwin) OSI=2 ;;
  *) die "unsupported OS $(uname -s) (Linux and macOS only)" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) ARCHI=1 ;;
  arm64 | aarch64) ARCHI=2 ;;
  *) die "unsupported architecture $(uname -m) (amd64 and arm64 only)" ;;
esac

WANT=""
DO_TOOLS=1
DO_TEMPLATES=1
for a in "$@"; do
  case "$a" in
    --no-templates) DO_TEMPLATES=0 ;;
    --templates) DO_TOOLS=0 ;;
    -h | --help)
      sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    -*) die "unknown option $a" ;;
    *)
      echo "$TOOLS" | grep -q "^$a|" || die "unknown tool $a"
      WANT="$WANT $a"
      ;;
  esac
done

download() { # url dest
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    die "curl or wget is required"
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    die "sha256sum or shasum is required"
  fi
}

extract() { # archive dir
  mkdir -p "$2"
  case "$1" in
    *.zip)
      if command -v unzip >/dev/null 2>&1; then
        unzip -q -o "$1" -d "$2"
      else
        tar -xf "$1" -C "$2" 2>/dev/null || die "unzip is required to unpack $(basename "$1")"
      fi
      ;;
    *) tar -xzf "$1" -C "$2" ;;
  esac
}

install_tool() { # name version url-template os-names arch-names
  name=$1 ver=$2
  os=$(echo "$4" | cut -d, -f"$OSI")
  arch=$(echo "$5" | cut -d, -f"$ARCHI")
  url=$(echo "$3" | sed "s/{v}/$ver/g; s/{os}/$os/g; s/{arch}/$arch/g")
  asset=${url##*/}
  if [ -x "$BIN/$name" ] && [ "$(cat "$BIN/.$name.version" 2>/dev/null)" = "$ver" ]; then
    echo "ok        $name $ver"
    return 0
  fi
  want=$(echo "$CHECKSUMS" | awk -v a="$asset" '$2 == a { print $1 }')
  [ -n "$want" ] || die "no pinned checksum for $asset"
  tmp=$(mktemp -d "$BIN/.dl.XXXXXX")
  download "$url" "$tmp/$asset" || {
    rm -rf "$tmp"
    die "download failed: $url"
  }
  got=$(sha256 "$tmp/$asset")
  if [ "$got" != "$want" ]; then
    rm -rf "$tmp"
    die "checksum mismatch for $asset: got $got, want $want"
  fi
  extract "$tmp/$asset" "$tmp/x"
  [ -f "$tmp/x/$name" ] || {
    rm -rf "$tmp"
    die "$asset does not contain $name"
  }
  chmod +x "$tmp/x/$name"
  mv -f "$tmp/x/$name" "$BIN/$name"
  echo "$ver" >"$BIN/.$name.version"
  rm -rf "$tmp"
  echo "installed $name $ver (sha256 verified)"
}

# nuclei's own updater (-update-templates) calls the GitHub API unauthenticated and exits 0 with an
# empty directory when rate-limited, so the release archive is fetched directly instead.
install_templates() {
  repo=https://github.com/projectdiscovery/nuclei-templates
  ver=${Q_NUCLEI_TEMPLATES:-}
  if [ -z "$ver" ]; then
    if command -v curl >/dev/null 2>&1; then
      ver=$(curl -fsSI "$repo/releases/latest" | tr -d '\r' | awk 'tolower($1) == "location:" { print $2 }')
    else
      ver=$(wget -q -S --max-redirect=0 -O /dev/null "$repo/releases/latest" 2>&1 | tr -d '\r' |
        awk 'tolower($1) == "location:" { print $2 }')
    fi
    ver=${ver##*/}
  fi
  case "$ver" in
    v[0-9]*) ;;
    *)
      if [ -f "$TEMPLATES/.q-version" ]; then
        echo "warning: could not find the latest nuclei-templates release; keeping $(cat "$TEMPLATES/.q-version")" >&2
        return 0
      fi
      die "could not find the latest nuclei-templates release (set Q_NUCLEI_TEMPLATES=vX.Y.Z)"
      ;;
  esac
  if [ "$(cat "$TEMPLATES/.q-version" 2>/dev/null)" = "$ver" ]; then
    echo "ok        nuclei-templates $ver"
    return 0
  fi
  num=${ver#v}
  tmp=$(mktemp -d "$BIN/.dl.XXXXXX")
  download "$repo/archive/refs/tags/$ver.tar.gz" "$tmp/t.tar.gz" &&
    download "$repo/releases/download/$ver/nuclei-templates-${num}_checksums.txt" "$tmp/sums" || {
    rm -rf "$tmp"
    die "nuclei-templates $ver download failed"
  }
  want=$(awk -v a="nuclei-templates-$num.tar.gz" '$2 == a { print $1 }' "$tmp/sums")
  got=$(sha256 "$tmp/t.tar.gz")
  if [ -z "$want" ] || [ "$got" != "$want" ]; then
    rm -rf "$tmp"
    die "checksum mismatch for nuclei-templates $ver: got $got, want ${want:-<none published>}"
  fi
  extract "$tmp/t.tar.gz" "$tmp/x"
  [ -d "$tmp/x/nuclei-templates-$num/http" ] || {
    rm -rf "$tmp"
    die "unexpected nuclei-templates archive layout"
  }
  echo "$ver" >"$tmp/x/nuclei-templates-$num/.q-version"
  rm -rf "$TEMPLATES"
  mv "$tmp/x/nuclei-templates-$num" "$TEMPLATES"
  rm -rf "$tmp"
  echo "installed nuclei-templates $ver (sha256 verified)"
}

mkdir -p "$BIN"
if [ "$DO_TOOLS" = 1 ]; then
  echo "$TOOLS" | while IFS='|' read -r name ver url oses arches; do
    [ -n "$name" ] || continue
    case " ${WANT:-$name} " in *" $name "*) ;; *) continue ;; esac
    install_tool "$name" "$ver" "$url" "$oses" "$arches"
  done
fi

if [ "$DO_TEMPLATES" = 1 ]; then
  case " ${WANT:-nuclei} " in *" nuclei "*) install_templates ;; esac
fi
