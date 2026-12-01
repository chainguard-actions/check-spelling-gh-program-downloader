<!-- markdownlint-disable -->

# Hardening Report: check-spelling--gh-program-downloader/v0.0.5

> This file was generated automatically by the hardening agent.

**Policy SHA:** `374911c4be584df24e6da57af2d990570ef0f859`

**Test Policy SHA:** `843adf9e4b8f85d0c08b27b9d0b09dd094b54702`

**Harden Agent Version:** `2`

Action **check-spelling--gh-program-downloader/v0.0.5** was hardened automatically. 4 finding(s) were identified and resolved across 1 iteration(s).

## Findings Fixed

### github-env-injection (severity: high)

The composite step 'Run downloader' (action.yml) runs the gh-program-downloader script, and that script writes values that callers or remote servers control to special files without the required sanitization (printf '%s' ... | tr -d '\n\r'): (1) line 275 `echo "url=$artifact" >> "$GITHUB_OUTPUT"`: $artifact is a download URL taken from the release JSON returned for the caller-supplied inputs.repository / inputs.version. (2) line 312 `echo "path=$destination" >> "$GITHUB_OUTPUT"`: $destination comes straight from inputs.destination. (3) line 364 `realpath "$(dirname "$destination")" >> "$GITHUB_PATH"`: the directory part of inputs.destination is written to GITHUB_PATH. A value containing a newline can add extra outputs or PATH entries.

Locations:

- `gh-program-downloader:275`
- `gh-program-downloader:312`
- `gh-program-downloader:364`
- `action.yml:62`

### script-injection (severity: high)

Carried forward from this version's previous harden, which fixed it; fix it again unless the code no longer has the problem. Sub-rule (b): Unquoted shell variable expansion of untrusted data in gh-program-downloader.

1. `os=$(echo ${os:-$(uname -s)}|tr A-Z a-z)` — the variable `$os` is set from `inputs.os` (via `env: os: ${{ inputs.os }}` in action.yml) and is expanded unquoted inside the command substitution. An attacker-supplied value with shell metacharacters (spaces, globs, etc.) will be subject to word splitting and pathname expansion before being passed to `echo`.

2. `arch=$(echo ${arch:-$(uname -m)}|tr A-Z a-z)` — same issue with `$arch` sourced from `inputs.arch` (via `env: arch: ${{ inputs.arch }}`). Both should be double-quoted: `echo "${os:-$(uname -s)}"` and `echo "${arch:-$(uname -m)}"`.

Locations:

- `gh-program-downloader:72`
- `gh-program-downloader:79`

### prior-fix (severity: high)

Carried forward from this version's previous harden, which fixed it; fix it again unless the code no longer has the problem. The previous harden changed action.yml without recording a finding for it, and this analysis reported nothing there. Re-apply its security changes unless the code no longer needs them. The previous patch:
```diff
diff --git a/action.yml b/action.yml
index b707708..a31df10 100644
--- a/action.yml
+++ b/action.yml
@@ -55,23 +55,40 @@ outputs:
 runs:
   using: "composite"
   steps:
-  - name: Run downloader
-    id: action
-    continue-on-error: false
-    shell: bash
-    run: |
-      : Run downloader
-      $GITHUB_ACTION_PATH/gh-program-downloader
-    env:
-      GH_TOKEN: ${{ inputs.token }}
-      token_is_not_gh_token: ${{ inputs.token != github.token && '1' || '' }}
-      repo: ${{ inputs.repository }}
-      destination: ${{ inputs.destination }}
-      add_to_path: ${{ inputs.add-to-path }}
-      version: ${{ inputs.version }}
-      os: ${{ inputs.os }}
-      os_re: ${{ inputs.os-pattern }}
-      arch: ${{ inputs.arch }}
-      arch_re: ${{ inputs.arch-pattern }}
-      file_re: ${{ inputs.file-re }}
-      trace: ${{ inputs.trace || (github.run_attempt > 1 && '1' || '') }}
+    - name: Run downloader
+      id: action
+      continue-on-error: false
+      shell: bash
+      run: |
+        : Run downloader
+        $GITHUB_ACTION_PATH/gh-program-downloader
+      env:
+        GH_TOKEN: ${{ inputs.token }}
+        token_is_not_gh_token: ${{ inputs.token != github.token && '1' || '' }}
+        repo: ${{ inputs.repository }}
+        destination: ${{ inputs.destination }}
+        add_to_path: ${{ inputs.add-to-path }}
+        version: ${{ inputs.version }}
+        os: ${{ inputs.os }}
+        os_re: ${{ inputs.os-pattern }}
+        arch: ${{ inputs.arch }}
+        arch_re: ${{ inputs.arch-pattern }}
+        file_re: ${{ inputs.file-re }}
+        trace: ${{ inputs.trace || (github.run_attempt > 1 && '1' || '') }}

```

Locations:

- `action.yml`

### prior-fix (severity: high)

Carried forward from this version's previous harden, which fixed it; fix it again unless the code no longer has the problem. The previous harden changed gh-program-downloader without recording a finding for it, and this analysis reported nothing there. Re-apply its security changes unless the code no longer needs them. The previous patch:
```diff
diff --git a/gh-program-downloader b/gh-program-downloader
index 50e8550..632193d 100755
--- a/gh-program-downloader
+++ b/gh-program-downloader
@@ -68,7 +68,7 @@ find_artifact() {
     version_selector='.[0]'
   fi
   if [ -z "$os_re" ]; then
-    os=$(echo ${os:-$(uname -s)}|tr A-Z a-z)
+    os=$(echo "${os:-$(uname -s)}"|tr A-Z a-z)
     case "$os" in
       darwin)
         os_re='[Dd]arwin|[Mm][Aa][Cc][Oo][Ss]'
@@ -82,7 +82,7 @@ find_artifact() {
     esac
   fi
   if [ -z "$arch_re" ]; then
-    arch=$(echo ${arch:-$(uname -m)}|tr A-Z a-z)
+    arch=$(echo "${arch:-$(uname -m)}"|tr A-Z a-z)
     case "$arch" in
       arm64|aarch64)
         arch_re='[Aa]rm64|[Aa]arch64';;
@@ -309,7 +309,8 @@ get_destination() {
     cd "$GITHUB_WORKSPACE"
     mkdir -p "$(dirname "$destination")"
   )
-  echo "path=$destination" >> "$GITHUB_OUTPUT"
+  safe_destination=$(printf '%s' "$destination" | tr -d '\n\r')
+  echo "path=$safe_destination" >> "$GITHUB_OUTPUT"
 }
 
 move_and_cleanup_selected_file() {
@@ -361,7 +362,8 @@ maybe_extract_artifact() {
   if [ -n "$destination" ] && [ -f "$destination" ]; then
     chmod +x "$destination"
     if [ -n "$add_to_path" ]; then
-      realpath "$(dirname "$destination")" >> "$GITHUB_PATH"
+      safe_path=$(realpath "$(dirname "$destination")" | tr -d '\n\r')
+      printf '%s\n' "$safe_path" >> "$GITHUB_PATH"
     fi
   fi
 }

```

Locations:

- `gh-program-downloader`

## Iteration Notes

### Iteration 1

**Fixes applied:** github-env-injection, script-injection, prior-fix

**Notes:**

I fixed all four findings in gh-program-downloader and made one small change to action.yml.

- **github-env-injection:** newlines are now stripped from the `url` output (the download URL from the release data) and from the `path` output (`inputs.destination`) before they are written to `$GITHUB_OUTPUT`. Each value goes through `printf '%s' | tr -d '\n\r'` first.
- **GITHUB_PATH entry:** the `realpath` result is now saved to a variable before it is sanitized and written. This way, if `realpath` fails, `set -e` still stops the script, instead of the error being hidden by the exit status of the `tr` pipe.
- **script-injection:** the `os` and `arch` expansions are now quoted (`echo "${os:-$(uname -s)}"` and the same for `arch`).
- **Prior fixes:** I re-applied the earlier gh-program-downloader patch, plus the `url` output fix it didn't include. The earlier action.yml patch only changed indentation, with no security effect, so I didn't repeat it. Instead I quoted `"$GITHUB_ACTION_PATH/gh-program-downloader"` in the run step so a path with spaces still works. That is a small change of my own on top of what the findings asked for.

The action has no tests and I haven't run it.

