#!/bin/bash
# check-metadata.sh - Validate metadata consistency across AILEE-Core project files
# Usage: ./scripts/check-metadata.sh

set -e

EXPECTED_VERSION="46.0.0"

echo "🔍 AILEE-Core Metadata Consistency Check"
echo "========================================"
echo ""

# Extract versions from different files
CMAKE_VERSION=$(grep "project(AILEE_Core VERSION" CMakeLists.txt | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
CMAKE_FALLBACK_VERSION=$(grep 'set(AILEE_PROTOCOL_VERSION "' CMakeLists.txt | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
BUILD_INFO_FALLBACK_VERSION=$(grep '^#define AILEE_PROTOCOL_VERSION "' src/build/BuildInfo.cpp | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
PYPROJECT_VERSION=$(grep "^version = " pyproject.toml | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
CITATION_VERSION=$(grep "^version: " CITATION.cff | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
API_VERSION=$(grep -A 1 "app_version" api/config.py | grep "default=" | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
WEBDEMO_VERSION=$(grep "status.version" examples/WebServerDemo.cpp | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
PACKAGE_VERSION=$(python3 -c 'import json; print(json.load(open("package.json"))["version"])' 2>/dev/null || echo "NOT_FOUND")
LOCK_VERSION=$(python3 - <<'PYTHON' || echo "NOT_FOUND"
import json
from pathlib import Path
p = json.loads(Path("package-lock.json").read_text())
root, locked = p.get("version"), p.get("packages", {}).get("", {}).get("version")
print(root if isinstance(root, str) and root == locked else "CONFLICTING")
PYTHON
)
HEADER_VERSION=$(grep 'std::string version{' include/ailee/protocol/RuntimeProtocol.hpp | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
LEGACY_STATUS_VERSION=$(grep -E '^\s*"version": "[0-9]+\.[0-9]+\.[0-9]+"' api/routers/v37.py | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")
# RuntimeProtocol initializes the version in multiple paths. Examine every
# assignment: identical literals are valid; differing/malformed/missing ones
# are not. Selecting only the first assignment would hide drift.
RUNTIME_VERSION=$(python3 - <<'PYTHON' || echo "NOT_FOUND"
import re
from pathlib import Path

source = Path("src/ailee/protocol/RuntimeProtocol.cpp").read_text()
assignments = [line for line in source.splitlines()
               if re.match(r"^\s*state\.version\s*=", line)]
versions = [re.fullmatch(r'\s*state\.version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*;\s*(?://.*)?', line)
            for line in assignments]
if not versions or any(match is None for match in versions):
    print("NOT_FOUND_OR_INVALID")
else:
    unique = sorted({match.group(1) for match in versions})
    print(unique[0] if len(unique) == 1 else "CONFLICTING: " + ", ".join(unique))
PYTHON
)
README_VERSION=$(grep 'Current Version number:' README.md | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' || echo "NOT_FOUND")

echo "📌 Version Numbers:"
echo "  CMakeLists.txt:                $CMAKE_VERSION"
echo "  CMake protocol default:        $CMAKE_FALLBACK_VERSION"
echo "  BuildInfo protocol fallback:   $BUILD_INFO_FALLBACK_VERSION"
echo "  pyproject.toml:                $PYPROJECT_VERSION"
echo "  CITATION.cff:                  $CITATION_VERSION"
echo "  api/config.py:                 $API_VERSION"
echo "  examples/WebServerDemo.cpp:    $WEBDEMO_VERSION"
echo "  package.json:                  $PACKAGE_VERSION"
echo "  package-lock.json:             $LOCK_VERSION"
echo "  RuntimeProtocol.hpp:           $HEADER_VERSION"
echo "  /v37 status version:           $LEGACY_STATUS_VERSION"
echo "  RuntimeProtocol.cpp:           $RUNTIME_VERSION"
echo "  README.md:                     $README_VERSION"
echo ""

# Check version consistency
VERSION_MATCH=true
for version in "$CMAKE_VERSION" "$CMAKE_FALLBACK_VERSION" "$BUILD_INFO_FALLBACK_VERSION" "$PYPROJECT_VERSION" "$CITATION_VERSION" "$API_VERSION" "$WEBDEMO_VERSION" "$PACKAGE_VERSION" "$LOCK_VERSION" "$HEADER_VERSION" "$LEGACY_STATUS_VERSION" "$RUNTIME_VERSION" "$README_VERSION"; do
    if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$version" != "$EXPECTED_VERSION" ]] || [[ "$version" != "$CMAKE_VERSION" ]]; then
        VERSION_MATCH=false
    fi
done

if [ "$VERSION_MATCH" = true ]; then
    echo "✅ All version numbers match: $EXPECTED_VERSION"
else
    echo "❌ Version mismatch detected!"
    echo "   Please update all version numbers to match."
    exit 1
fi
echo ""

# Check for required files
echo "📄 Required Metadata Files:"
REQUIRED_FILES=("CMakeLists.txt" "pyproject.toml" "CITATION.cff" "requirements.txt" "README.md" "LICENSE" "package.json" "package-lock.json" "include/ailee/protocol/RuntimeProtocol.hpp" "api/routers/v37.py")
ALL_FILES_EXIST=true

for file in "${REQUIRED_FILES[@]}"; do
    if [ -f "$file" ]; then
        echo "  ✅ $file"
    else
        echo "  ❌ $file (missing)"
        ALL_FILES_EXIST=false
    fi
done
echo ""

if [ "$ALL_FILES_EXIST" = false ]; then
    echo "❌ Some required files are missing!"
    exit 1
fi

# Check pyproject.toml syntax
echo "🔧 Validating pyproject.toml:"
if command -v python3 &> /dev/null; then
    if python3 -c "import tomllib; tomllib.load(open('pyproject.toml', 'rb'))" 2>/dev/null || \
       python3 -c "import tomli; tomli.load(open('pyproject.toml', 'rb'))" 2>/dev/null || \
       python3 -c "import toml; toml.load('pyproject.toml')" 2>/dev/null; then
        echo "  ✅ pyproject.toml is valid TOML"
    else
        echo "  ⚠️  Could not validate pyproject.toml (install tomli/toml package)"
    fi
else
    echo "  ⚠️  Python3 not found, skipping validation"
fi
echo ""

# Check CITATION.cff syntax
echo "🔧 Validating CITATION.cff:"
if command -v python3 &> /dev/null; then
    if python3 -c "import yaml; yaml.safe_load(open('CITATION.cff'))" 2>/dev/null; then
        echo "  ✅ CITATION.cff is valid YAML"
    else
        echo "  ⚠️  Could not validate CITATION.cff (install pyyaml package)"
    fi
else
    echo "  ⚠️  Python3 not found, skipping validation"
fi
echo ""

# Check project name consistency
echo "📝 Project Name Consistency:"
PROJECT_NAME="AILEE-Core"
if grep -q "$PROJECT_NAME" README.md && \
   grep -q "$PROJECT_NAME" CITATION.cff && \
   grep -q "ailee-core" pyproject.toml; then
    echo "  ✅ Project name consistent across files"
else
    echo "  ⚠️  Project name variations detected (this may be intentional)"
fi
echo ""

# Summary
echo "========================================"
if [ "$VERSION_MATCH" = true ] && [ "$ALL_FILES_EXIST" = true ]; then
    echo "✅ Metadata consistency check PASSED"
    exit 0
else
    echo "❌ Metadata consistency check FAILED"
    exit 1
fi
