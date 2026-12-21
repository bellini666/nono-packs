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
# 2.1.0: After a Bash call that exits 0, accept only a path next to the denial
# phrase, so printed text that mentions a denial is ignored. Replace the
# allowed-paths list and the restart options with the NONO_READ / NONO_ALLOW
# command that bellini666's `claude` wrapper reads.
# 2.0.0: Confirm every candidate path with `nono why` before injecting context,
# and handle PostToolUse here too, replacing nono-hook-bash.sh.
# 1.4.0: Gate on the failure's own output fields (error, tool_response
# stdout/stderr, tool_result) instead of the whole hook payload.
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

DENIAL_LINES=$( {
    echo "$OUTPUT" | grep -iE 'operation not permitted|permission denied'
    echo "$OUTPUT" | grep -E '\b(EPERM|EACCES)\b'
} | sort -u | head -n 50)
if [ -z "$DENIAL_LINES" ]; then
    exit 0
fi

# A tab would collapse empty fields in `read`; the unit separator doesn't.
IFS=$'\x1f' read -r EVENT TOOL TOOL_PATH CWD < <(echo "$INPUT" | jq -r '[.hook_event_name // "PostToolUseFailure", .tool_name // "", .tool_input.file_path // "", .cwd // ""] | join("\u001f")' 2>/dev/null)

resolve() {
    case "$1" in
    \~) printf '%s\n' "$HOME" ;;
    \~/*) printf '%s\n' "$HOME/${1#\~/}" ;;
    /*) printf '%s\n' "$1" ;;
    *) [ -n "$CWD" ] && printf '%s\n' "$CWD/$1" ;;
    esac
}

# The command succeeded, so its output may be a file or log that quotes a denial.
# Accept `tool: <path>: Permission denied`, `cannot open '<path>': Permission
# denied`, and the reversed `Operation not permitted: <path>` (zsh, Python), only
# when nothing follows on the line.
adjacent_path() {
    local p denial='([Oo]peration not permitted|[Pp]ermission denied)'
    p=$(printf '%s\n' "$1" | sed -nE \
        -e "s/^[^ ]+: [^'\`]*'([^']+)': ${denial}\$/\1/p;t" \
        -e "s/^[^ ]+: ([^:'\`]+): ${denial}\$/\1/p;t" \
        -e "s/^[^\`]*${denial}: ['\"]?([~\/][^'\"]*)['\"]?\$/\2/p")
    if [ -n "$p" ]; then
        resolve "$p"
    fi
}

# Tried in order, first match wins, so a path with spaces isn't also split into
# fragments: `ls: <path>: Operation not permitted` (BSD and GNU tools, shells;
# the tool name has no spaces),
# a quoted path (Python, Node, GNU coreutils), then bare absolute paths
# (`dial unix <path>: connect`). An errno name such as Node's `EPERM:` is not
# a path.
line_paths() {
    local p
    if [ "$EVENT" = PostToolUse ]; then
        adjacent_path "$1"
        return
    fi
    p=$(printf '%s\n' "$1" | sed -nE "s/^[^: ]+: '?([^']+)'?: ([Oo]peration not permitted|[Pp]ermission denied).*/\1/p")
    if [ -n "$p" ] && ! [[ "$p" =~ ^E[A-Z]+$ ]]; then
        resolve "$p"
        return
    fi
    p=$(printf '%s\n' "$1" | grep -oE "'[^']*/[^']*'|\"[^\"]*/[^\"]*\"" | sed -E "s/^['\"]//; s/['\"]$//")
    if [ -z "$p" ]; then
        p=$(printf '%s\n' "$1" | grep -oE '(~|/)[^[:space:]:'"'"'"`,()]+')
    fi
    while IFS= read -r q; do
        [ -n "$q" ] && resolve "$q"
    done <<< "$p"
}

CANDIDATES=$( {
    [ -n "$TOOL_PATH" ] && printf '%s\n' "$TOOL_PATH"
    while IFS= read -r line; do
        line_paths "$line"
    done <<< "$DENIAL_LINES"
} | awk '!seen[$0]++' | head -n 8)

# Unix permissions decide only when the file belongs to someone else or lacks
# the owner write bit; otherwise a write the sandbox denied is the cause.
unix_allows_write() {
    local target="$1" meta
    [ -e "$target" ] || target=$(dirname "$target")
    # GNU first: GNU `stat -f` means file-system status and prints it anyway.
    meta=$(stat -c '%u %a' "$target" 2>/dev/null || stat -f '%u %Lp' "$target" 2>/dev/null) || return 1
    [ "${meta%% *}" = "$(id -u)" ] && [ $((8#${meta##* } & 8#200)) -ne 0 ]
}

why_denied() {
    local out
    out=$(nono why --self "$@" 2>/dev/null | sed -E 's/\x1b\[[0-9;]*m//g')
    [ "$(echo "$out" | awk 'NF { print $1; exit }')" = "DENIED" ] || return 1
    printf '$ nono why --self %s\n%s\n' "$*" "$out"
}

case "$TOOL" in
Read) OPS="read" ;;
Write | Edit) OPS="write" ;;
*) OPS="read write" ;;
esac

WHY=""
FIRST_BLOCKED=""
GRANT=NONO_READ
while IFS= read -r p; do
    [ -z "$p" ] && continue
    result=""
    for op in $OPS; do
        if [ "$op" = write ] && ! unix_allows_write "$p"; then
            continue
        fi
        if result=$(why_denied --path "$p" --op "$op"); then
            break
        fi
        result=""
    done
    if [ -z "$result" ] && echo "$DENIAL_LINES" | grep -F -- "$p" | grep -qiE 'connect|dial unix|socket'; then
        result=$(why_denied --unix-socket "$p") || result=""
    fi
    if [ -n "$result" ]; then
        WHY+="${result}"$'\n\n'
        if [ -z "$FIRST_BLOCKED" ] && [[ "$result" != *"Reason: filesystem_deny"* ]]; then
            FIRST_BLOCKED=$p
            [ "$op" = write ] && GRANT=NONO_ALLOW
        fi
    fi
done <<< "$CANDIDATES"

if [ -z "$WHY" ]; then
    exit 0
fi

if [ -n "$FIRST_BLOCKED" ]; then
    FIX="give them this command to restart with access (NONO_READ grants reads, NONO_ALLOW reads and writes, several paths are comma-separated):

    ${GRANT}=$(printf '%q' "$FIRST_BLOCKED") claude"
else
    FIX="say that a nono profile rule blocks it, so only a profile change can grant it."
fi

CONTEXT="[NONO SANDBOX - PERMISSION DENIED]

${WHY}If the task can go on without this path, continue and mention the gap in your reply. If it can't, tell the user which path is blocked and ${FIX}

Never widen the sandbox yourself."

jq -n --arg event "$EVENT" --arg ctx "$CONTEXT" '{
  "hookSpecificOutput": {
    "hookEventName": $event,
    "additionalContext": $ctx
  }
}'
