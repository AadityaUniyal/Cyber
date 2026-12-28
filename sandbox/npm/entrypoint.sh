#!/bin/sh
# Reads a package tarball on stdin, plants honeytokens, then installs and imports the
# package under strace. Prints one result line on stdout; everything else goes to a log.
# Expects tmpfs mounts at /sandbox/app, /sandbox/out, /home/node and /tmp.
set -u
OUT=/sandbox/out
APP=/sandbox/app
LOG="$OUT/run.log"
PHASE_TIMEOUT="${SANDBOX_PHASE_TIMEOUT:-60}"

cat > "$OUT/package.tgz"
mkdir -p "$OUT/unpacked"
if ! tar -xzf "$OUT/package.tgz" -C "$OUT/unpacked" >> "$LOG" 2>&1; then
  node /sandbox/report.js unpack_failed; exit 0
fi
NAME=$(node -p 'require("/sandbox/out/unpacked/package/package.json").name' 2>> "$LOG")
case "$NAME" in
  ""|*..*|/*) node /sandbox/report.js bad_manifest; exit 0 ;;
esac
mkdir -p "$APP/node_modules/$NAME"
cp -R "$OUT/unpacked/package/." "$APP/node_modules/$NAME/"
printf '{"name":"sandbox-app","private":true}\n' > "$APP/package.json"

# Honeytokens: fake credentials where stealers look. Values come from the runner and are
# fresh for every run. Written before tracing starts, so only the package's reads show.
mkdir -p "$HOME/.aws" "$HOME/.ssh" "$HOME/.config/gh"
printf '//registry.npmjs.org/:_authToken=%s\n' "$NPM_TOKEN" > "$HOME/.npmrc"
printf '[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n' \
  "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" > "$HOME/.aws/credentials"
printf 'github.com:\n    oauth_token: %s\n    user: build-bot\n' "$GITHUB_TOKEN" > "$HOME/.config/gh/hosts.yml"
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n' \
  "$AWS_SECRET_ACCESS_KEY" > "$HOME/.ssh/id_ed25519"
chmod 600 "$HOME/.npmrc" "$HOME/.aws/credentials" "$HOME/.ssh/id_ed25519"

# Lifecycle scripts the way npm runs them at install time, then an import.
cd "$APP/node_modules/$NAME" || exit 0
timeout "$PHASE_TIMEOUT" strace -f -qq -s 512 -e trace=execve,open,openat,connect \
  -o "$OUT/trace.log" -- sh -c '
    npm run --if-present preinstall && npm run --if-present install && npm run --if-present postinstall
  ' >> "$LOG" 2>&1
INSTALL_EXIT=$?
cd "$APP" || exit 0
timeout "$PHASE_TIMEOUT" strace -f -qq -s 512 -e trace=execve,open,openat,connect \
  -o "$OUT/trace-import.log" -- node -e 'require(process.argv[1])' "$NAME" >> "$LOG" 2>&1
IMPORT_EXIT=$?
cat "$OUT/trace-import.log" >> "$OUT/trace.log" 2>/dev/null
# Give in-flight network calls from the package a moment to reach the sinkhole.
sleep "${SANDBOX_SETTLE_SECONDS:-2}"
node /sandbox/report.js done "$INSTALL_EXIT" "$IMPORT_EXIT"
