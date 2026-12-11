#!/usr/bin/bash

# Ends an interrupted `run` (#4284): stops socat, so the connection to the
# daemon closes and the daemon stops the task, then exits with `$1`, 128 +
# the signal. Reads the locals of the `__min_rpc` that set the trap.
__min_run_interrupted() {
    if [[ -n "${sock_pid:-}" ]]; then
        kill -TERM "$sock_pid" 2>/dev/null
    fi
    if [[ -n "${sock_err:-}" ]]; then
        rm -f -- "$sock_err"
    fi
    exit "$1"
}

__min_rpc() {
    local method="$1"
    shift
    local data="$@"

    local error="false"
    local env_pairs=()

    # #4284: a SIGINT or SIGTERM sent to this command alone, as `kill` or
    # a supervisor sends it, leaves socat running and the connection open,
    # so the daemon would let the task run on. End socat, which closes the
    # connection, and the daemon then stops the task. The command exits
    # with 128 + signal, as the shell does.
    local sock_out sock_pid="" sock_err=""
    if [[ "$method" == "run" ]]; then
        trap '__min_run_interrupted 130' INT
        trap '__min_run_interrupted 143' TERM
        # socat is the process substitution itself, so `$!` is socat and
        # the trap can end it. Its stderr is held back: a socat that the
        # trap ended is not a failure of min, and one that failed on its
        # own is reported below.
        sock_err="$(mktemp)" || return 1
        exec {sock_out}< <(exec socat -,ignoreeof UNIX-CONNECT:/run/minenv_sock 2>"$sock_err" <<<"${method}%${data}")
        sock_pid=$!
    else
        exec {sock_out}< <(exec socat -,ignoreeof UNIX-CONNECT:/run/minenv_sock <<<"${method}%${data}")
    fi

    # Local, so a `set_env:line:...` writes the shell's `line` and the next
    # read does not overwrite it.
    local line
    while IFS= read -r line; do
        local tag="${line%%:*}"
        local rest="${line#*:}"
        case "$tag" in
            msg)
                echo "$rest"
                ;;
            set_env)
                local varname="${rest%%:*}"
                local varval="${rest#*:}"
                # The name comes from package metadata, and bash would
                # evaluate a crafted one (array subscripts in `declare`
                # run commands). Only export names that are bare
                # identifiers. `declare -g` writes the global even where
                # a local of the same name, here or in a caller, would
                # take a plain assignment. Its value stays literal unless
                # the global is an array and the value opens with `(`,
                # which is read as an array list, so that is refused.
                if [[ ! "$varname" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
                    printf 'min: refusing to export environment variable with an invalid name: %s\n' "$varname" >&2
                elif [[ "$varval" == \(* ]]; then
                    printf 'min: refusing to export %s: a value starting with ( would be read as an array\n' "$varname" >&2
                else
                    declare -gx -- "${varname}=${varval}"
                    env_pairs+=("${varname}=${varval}")
                fi
                ;;
            done)
                break
                ;;
            error)
                echo "error:$rest" >&2
                error="true"
                break
                ;;
        esac
    done <&"$sock_out"
    exec {sock_out}<&-
    if [[ "$method" == "run" ]]; then
        trap - INT TERM
        # A run's daemon closes the connection when the task ends and sends
        # no end line, so a connection that failed reads the same as a run
        # that ended. socat's status tells them apart.
        if ! wait "$sock_pid"; then
            cat -- "$sock_err" >&2
            error="true"
        fi
        rm -f -- "$sock_err"
    fi

    if [[ ${#env_pairs[@]} -gt 0 ]]; then
        echo ""
        echo "Run the following to apply environment variables in your current shell:"
        echo "  export ${env_pairs[*]}"
    fi

    if [[ "$error" == "true" ]]; then
        return 1
    fi
}

min_search() {
    local term="$1"
    if [[ -z "$term" || -z "$term" ]]; then
        echo "Usage: min_search <search term>" >&2
        return 1
    fi

    __min_rpc "search" "$term"
}

min_patched_pkg() {
    local pkg="$1"
    if [[ "$pkg" == "-h" || "$pkg" == "--help" ]]; then
        echo "Usage: min package patched-build <package-name>" >&2
        return 0
    fi
    if [[ -z "$pkg" || "$pkg" == -* ]]; then
        echo "Usage: min package patched-build <package-name>" >&2
        return 1
    fi

    __min_rpc "patched-pkg" "$pkg"
}

__min_add() {
    local prefix="$1"
    shift
    local packages="$@"
    if [[ -z "$prefix" || -z "$packages" ]]; then
        echo "Usage: min_add [--session|--build|--runtime|--task <taskname>] <packages>" >&2
        return 1
    fi

    __min_rpc "$prefix" "$packages"
}

min_add() {
    local flag="$1"

    # If no flag provided, or first arg isn't a flag, default to --session
    if [[ -z "$flag" || "$flag" != --* ]]; then
        echo "No --flag provided, defaulting to adding package(s) for this session only"
        flag="--session"
    else
        shift
    fi

    if [[ -z "$1" ]]; then
        echo "Usage: min add [--session|--build|--runtime|--task] <packages>" >&2
        return 1
    fi

    local prefix
    case "$flag" in
        --session)   prefix="add-session"   ;;
        --build)     prefix="add-build"     ;;
        --runtime)   prefix="add-runtime"   ;;
        --task)      prefix="add-task"      ;;
        *)
            echo "error: unknown flag '$flag'. Expected --session, --build, --runtime, or --task" >&2
            return 1
            ;;
    esac

    __min_add "$prefix" "$@"
}

min_run() {
    __min_rpc "run" "$@"
}

min_task() {
    local subcmd="$1"
    shift

    case "$subcmd" in
        run)
            min_run "$@"
            ;;
        *)
            echo "error: unknown subcommand '$subcmd'. Expected 'run'" >&2
            return 1
            ;;
    esac
}

min_package() {
    local subcmd="$1"
    shift

    case "$subcmd" in
        patched-build)
            min_patched_pkg "$@"
            ;;
        build)
            echo "error: 'build' subcommand not supported in mip sandbox." >&2
            return 1
            ;;
        search)
            min_search "$@"
            ;;
        add)
            min_add "$@"
            ;;
        *)
            echo "error: unknown subcommand '$subcmd'. Expected 'add', 'search', or 'patched-build'" >&2
            return 1
            ;;
    esac
}

min_check() {
    __min_rpc "check" "$@"
}

# If invoked directly as a script (not sourced), handle invocation
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    subcmd="$1"
    shift
    case "$subcmd" in
        add)
            min_add "$@"
            ;;
        search)
            min_search "$@"
            ;;
        run)
            min_run "$@"
            ;;
        task)
            min_task "$@"
            ;;
        package|pkg)
            min_package "$@"
            ;;
        check)
            min_check "$@"
            ;;
        *)
            echo "Usage: min <subcommand>" >&2
            echo "" >&2
            echo "Add packages: min add [--session|--build|--runtime|--task] <packages>" >&2
            echo "Run a task: min task run <task name>" >&2
            echo "Search for packages: min package search <query>" >&2
            echo "Check minimal configuration (bare, by exception): min check" >&2
            echo "Try building a package (with potentially-stale dependencies): min package patched-build <package name>" >&2
            exit 1
            ;;
    esac
fi
