#!/usr/bin/env bash
# nono-hook.sh - Claude Code plugin hook for nono sandbox diagnostics
# Version: 2.1.0
#
# Fires on PostToolUseFailure for Read|Write|Edit|Bash and on PostToolUse for
# Bash, since a Bash call that exits 0 can still hide a denial
# (`ls denied | head`, `cmd || true`). Denial phrases also show up in output
# that has nothing to do with the sandbox (git's "Permission denied
# (publickey)", a file that quotes the phrase), so context is injected only for
# paths that `nono why --self` reports as DENIED.
#
# 2.1.0: After a Bash call that exits 0, accept only whole error lines, so
# printed text that mentions a denial is ignored. Replace the allowed-paths list
# and the restart options with the NONO_READ / NONO_ALLOW commands that
# bellini666's `claude` wrapper reads.
# 2.0.0: Confirm every candidate path with `nono why` before injecting context,
# and handle PostToolUse here too, replacing nono-hook-bash.sh.
# 1.4.0: Gate on the failure's own output fields (error, tool_response
# stdout/stderr, tool_result) instead of the whole hook payload, so a
# tool_input command that merely mentions a denial phrase no longer
# triggers the hook when the actual failure is unrelated.
# 1.3.0: Option B now points at ~/.config/nono/profile-drafts/ + promote
# CLI, since profiles/ is no longer writable from inside the sandbox.

if [ -z "$NONO_CAP_FILE" ] || [ ! -f "$NONO_CAP_FILE" ]; then
    exit 0
fi
if ! command -v jq &> /dev/null || ! command -v nono &> /dev/null; then
    exit 0
fi

INPUT=$(cat)

# tool_input is deliberately excluded: a command whose text mentions a denial
# phrase must not count as a denial.
OUTPUT=$(echo "$INPUT" | jq -r '[(.error // empty), (.tool_response.stdout? // empty), (.tool_response.stderr? // empty), (if (.tool_response // null) | type == "string" then .tool_response else empty end), (if (.tool_result // null) | type == "string" then .tool_result else empty end)] | join("\n")' 2>/dev/null)

DENIAL='([Oo]peration not permitted|[Pp]ermission denied)'

# Web URLs go, since `https://host/x` would leave `//host/x` as a path, and every
# quote style becomes a plain quote.
DENIAL_LINES=$( {
    echo "$OUTPUT" | grep -iE 'operation not permitted|permission denied'
    echo "$OUTPUT" | grep -E '\b(EPERM|EACCES)\b'
} | sort -u | head -n 50 | sed -E -e 's#(unix|file)://+#/#g' -e "s#[a-z]+://[^[:space:]\"'\`]*##g" -e "s/(\`|‘|’)/'/g")
if [ -z "$DENIAL_LINES" ]; then
    exit 0
fi

# A tab would collapse empty fields in `read`; the unit separator doesn't.
IFS=$'\x1f' read -r EVENT TOOL TOOL_PATH CWD < <(echo "$INPUT" | jq -r '[.hook_event_name // "PostToolUseFailure", .tool_name // "", .tool_input.file_path // "", .cwd // ""] | join("\u001f")' 2>/dev/null)

# The command succeeded, so its output may be a file or log that quotes a denial.
# Only a whole error line counts, with nothing after it.
if [ "$EVENT" = PostToolUse ]; then
    DENIAL_LINES=$(echo "$DENIAL_LINES" | grep -E "^[^[:space:]]+: .*: $DENIAL\$|$DENIAL: '?[~/][^']*'?\$")
fi

# Tried in order, first match wins, so a path with spaces isn't also split into
# fragments: a path right before or (zsh) after the denial phrase, quoted paths,
# then any bare path (`dial unix <path>: connect`).
line_paths() {
    local p path='((~|\.{0,2})/[^:'"'"'"]*)'
    p=$(echo "$1" | sed -nE -e "s#^(.*[[:space:]])?$path: $DENIAL.*#\\2#p" -e "s#^[^[:space:]]+: $DENIAL: $path\$#\\2#p")
    if [ -z "$p" ]; then
        p=$(echo "$1" | grep -oE "'[^']*/[^']*'|\"[^\"]*/[^\"]*\"" | sed -E "s/^.(.*).$/\\1/")
    fi
    if [ -z "$p" ]; then
        p=$(echo "$1" | grep -oE "(^|[[:space:]=(])(~|\.{0,2})/[^[:space:]'\",()]+" | sed -E -e 's/^[[:space:]=(]//' -e 's/:$//')
    fi
    echo "$p"
}

# `//` starts a code comment.
resolve() {
    case "$1" in
    "" | // | "// "*) ;;
    \~/*) echo "$HOME/${1#\~/}" ;;
    /*) echo "$1" ;;
    *) echo "$CWD/$1" ;;
    esac
}

CANDIDATES=$( {
    echo "$TOOL_PATH"
    while IFS= read -r line; do
        line_paths "$line"
    done <<< "$DENIAL_LINES"
} | while IFS= read -r p; do resolve "$p"; done | awk '!seen[$0]++' | head -n 8)

# `test -w` would reflect the sandbox's own denial, so this reads the mode bits. A
# path that doesn't exist yet is created in its nearest existing ancestor.
unix_allows_write() {
    local target="$1" meta uid gid mode
    while [ ! -e "$target" ] && [ "$target" != / ]; do
        target=$(dirname "$target")
    done
    # GNU first: GNU `stat -f` means file-system status and prints it anyway.
    meta=$(stat -L -c '%u %g %a' "$target" 2>/dev/null || stat -L -f '%u %g %Lp' "$target" 2>/dev/null) || return 1
    read -r uid gid mode <<< "$meta"

    if [ "$(id -u)" = 0 ]; then
        return 0
    elif [ "$uid" = "$(id -u)" ]; then
        [ $((8#$mode & 8#200)) -ne 0 ]
    elif [[ " $(id -G) " == *" $gid "* ]]; then
        [ $((8#$mode & 8#020)) -ne 0 ]
    else
        [ $((8#$mode & 8#002)) -ne 0 ]
    fi
}

case "$TOOL" in
Read) OPS="read" ;;
Write | Edit) OPS="write" ;;
*) OPS="read write" ;;
esac

WHY=""
WHY_ERROR=""
BLOCKED=""
while IFS= read -r p; do
    [ -z "$p" ] && continue
    for op in $OPS; do
        if [ "$op" = write ] && ! unix_allows_write "$p"; then
            continue
        fi
        if ! out=$(nono why --self --path "$p" --op "$op" 2>&1); then
            WHY_ERROR=$out
        elif echo "$out" | grep -q '^[^ ]*DENIED'; then
            WHY+="\$ nono why --self --path $p --op $op"$'\n'"$out"$'\n\n'
            # A restart can't lift a filesystem.deny rule.
            [[ "$out" == *"Reason: filesystem_deny"* ]] || BLOCKED=${BLOCKED:-$p}
        fi
    done
done <<< "$CANDIDATES"

if [ -n "$WHY" ]; then
    if [ -n "$BLOCKED" ]; then
        BLOCKED_ARG=$(printf '%q' "$BLOCKED")
        FIX="give them the matching command to restart with access (several paths are comma-separated):

    NONO_READ=$BLOCKED_ARG claude     # if the task only reads it
    NONO_ALLOW=$BLOCKED_ARG claude    # if the task writes to it"
    else
        FIX="say that a nono profile rule blocks it, so only a profile change can grant it."
    fi

    CONTEXT="[NONO SANDBOX - PERMISSION DENIED]

${WHY}If the task can go on without this path, continue and mention the gap in your reply. If it can't, tell the user which path is blocked and ${FIX}

Never widen the sandbox yourself."
elif [ -n "$WHY_ERROR" ]; then
    CONTEXT="[NONO SANDBOX - UNCONFIRMED] A permission failure could not be checked, so do not present it as a sandbox denial. \`nono why --self\` failed: $WHY_ERROR"
else
    exit 0
fi

jq -n --arg event "$EVENT" --arg ctx "$CONTEXT" '{
  "hookSpecificOutput": {
    "hookEventName": $event,
    "additionalContext": $ctx
  }
}'
