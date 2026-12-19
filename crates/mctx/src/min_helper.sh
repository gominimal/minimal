#!/usr/bin/bash

# 1 when this release refuses the old spellings of min's flags. The runner
# writes the value when it installs this script.
__min_refuses_old_spellings=__MIN_REFUSES_OLD_SPELLINGS__

# A help request in a subcommand slot, where `help` cannot be a verb.
__min_is_help() {
    case "$1" in
        -h|--help|help) return 0 ;;
        *) return 1 ;;
    esac
}

# A help request in an argument slot. A bare `help` there is a package
# name, search term, or task name, so only the flags count.
__min_is_help_flag() {
    case "$1" in
        -h|--help) return 0 ;;
        *) return 1 ;;
    esac
}

# A help flag anywhere in the arguments. Only for commands whose every
# argument is a valueless flag or a package or object name, none of which
# can be `-h` or `--help`. `min run` forwards later arguments to the task.
__min_has_help_flag() {
    local arg
    for arg in "$@"; do
        if __min_is_help_flag "$arg"; then
            return 0
        fi
    done
    return 1
}

# Help text for the dispatch level named by $1 (default: top). Help
# requests print it to stdout and exit 0. Error paths print it to stderr.
# It never contacts the host. The text of each command that every kind of
# box offers is the same in the session box's helper.
__min_usage() {
    case "${1:-top}" in
        top)
            cat <<'EOF'
Usage: min <command> [args]

The min helper inside a box. Box lifecycle
commands (start, stop, rm) run on the host.

Packages:
  add --box <pkg>...       Install packages and record them for this box
  add --build <pkg>...     Install packages and record them as build packages
  add --runtime <pkg>...   Install packages and record them as runtime packages
  add --task <pkg>...      Install packages and record them for this task
  package search <query>   Find packages in the registry
  package patched-build <pkg>
        Rebuild one package against cached dependencies

Project:
  task run <task> [args]   Run a task from minimal.toml
  check [--fix] [--packages] [--stacks] [<name>...]
        Check the packages and stacks

Run 'min <command> --help' for details.
min pkg, min run and min search are short forms.
EOF
            ;;
        package)
            cat <<'EOF'
Usage: min package <command> [args]

Find and install packages. min pkg is the same command.

Commands:
  add [--box|--build|--runtime|--task] <pkg>...
        Install packages and record them in minimal.toml
  search <query>           Find packages in the registry
  patched-build <pkg>
        Rebuild one package against cached dependencies

Run 'min package <command> --help' for details.

Example:
  min package search ripgrep
EOF
            ;;
        add)
            cat <<'EOF'
Usage: min add [--box|--build|--runtime|--task] <pkg>...

Install packages into this box and record them in the box's
minimal.toml. The flag picks where the record goes. With no flag,
min add is min add --box. min package add is the same command.

Flags:
  --box        Record the packages in the packages list of
               [defaults.session]
  --build      Record the packages in stack.build_packages
  --runtime    Record the packages in stack.runtime_packages
  --task       Record the packages on the task that this box runs.
               Only the box of a running task accepts it.
  -h, --help   Print this help

--session is the 0.8 name of --box. Before release 0.9.0 it prints
a hint on stderr. Release 0.9.0 and later refuse it.

A package that sets environment variables prints an export line.
Run that line to set the variables in your current shell.

Example:
  min add --box jq
EOF
            ;;
        search)
            cat <<'EOF'
Usage: min package search <query>

List up to eight packages whose names are closest to <query>.
min search is the same command.

Example:
  min package search ripgrep
EOF
            ;;
        patched-build)
            cat <<'EOF'
Usage: min package patched-build <pkg>

Build one package against the cached builds of its dependencies.
It does not rebuild those dependencies first. Use it to iterate on
the build of one package. The result goes into the local cache,
apart from the builds that a normal build or install uses.

Example:
  min package patched-build my-tool
EOF
            ;;
        task)
            cat <<'EOF'
Usage: min task <command> [args]

Run the tasks that minimal.toml declares.

Commands:
  run <task> [args]   Run a task from minimal.toml

Run 'min task run --help' for details.

Example:
  min task run test
EOF
            ;;
        run)
            cat <<'EOF'
Usage: min task run <task> [args]

Run a task from minimal.toml in a new sandbox and pass it the
arguments. min run is the same command.

A task gets the values of the variables that it declares with
{ inherit = true } from this shell. The task reads stdin when stdin
is a pipe or a file. The command exits with the task's exit code.
An interactive task cannot run from inside a box. Run it on the
host.

A task with inherit_cwd = true starts in the current directory.
When the task cannot use that directory, it starts in the box's
working directory.

Flags:
  -h, --help   Print this help, when it comes before <task>. After
               <task>, --help goes to the task.

Example:
  min task run test --verbose
EOF
            ;;
        check)
            cat <<'EOF'
Usage: min check [--fix] [--packages] [--stacks] [<name>...]

Check the packages and stacks of this project. With neither
--packages nor --stacks, check both. With names, check only the
packages and stacks whose names match one of them.

Flags:
  --fix        Try to fix each issue that the check finds
  --packages   Check the packages
  --stacks     Check the stacks
  -h, --help   Print this help

Example:
  min check --fix
EOF
            ;;
    esac
}

# Holds back a SIGINT, SIGTERM or SIGHUP while a `run` starts a process
# whose pid it has not recorded yet: the signal is kept in
# `__min_pending`, a local of the `__min_rpc` that calls this, and
# `__min_arm_signals` acts on it once the pid is known. Ending the command
# there would leave that process, and the connection, behind.
__min_defer_signals() {
    trap '__min_pending=130' INT
    trap '__min_pending=143' TERM
    trap '__min_pending=129' HUP
}

# Lets a SIGINT, SIGTERM or SIGHUP end the `run`, and ends it now
# for a signal `__min_defer_signals` held back.
__min_arm_signals() {
    trap '__min_run_interrupted 130' INT
    trap '__min_run_interrupted 143' TERM
    trap '__min_run_interrupted 129' HUP
    if [[ -n "${__min_pending:-}" ]]; then
        __min_run_interrupted "$__min_pending"
    fi
}

# Ends an interrupted `run`: stops the stdin copy and socat, so
# the connection to the host closes, then exits with `$1`, 128 + the
# signal. Reads the locals of the `__min_rpc`
# that set the trap.
__min_run_interrupted() {
    if [[ -n "${feeder:-}" ]]; then
        kill -TERM "$feeder" 2>/dev/null
    fi
    if [[ -n "${sock_pid:-}" ]]; then
        kill -TERM "$sock_pid" 2>/dev/null
    fi
    exit "$1"
}

__min_rpc() {
    local method="$1"
    shift
    local data="$@"

    local error="false"
    local relayed=""
    local env_pairs=()
    local request="${method}%${data}"

    # A SIGINT, SIGTERM or SIGHUP sent to this command alone, as
    # `kill` or a supervisor sends it, leaves socat running and the
    # connection open. End socat and the stdin copy, which closes the
    # connection. The command exits with 128 + signal, as the shell does.
    # Nothing stops a nested run's task when its connection closes: the
    # task runs on. Until socat's pid is recorded, a signal is held back.
    local __min_pending=""
    if [[ "$method" == "run" ]]; then
        __min_defer_signals
    fi

    # A `run` whose stdin is a pipe or a file forwards that stdin to the
    # task. A last `stdin` group in the request says so. The host answers
    # with a `stdin:` line when the task starts, and only then does the stdin
    # follow the request on the connection, up to its EOF. A terminal stays
    # with this shell. `-t` keeps socat reading the host's answer after
    # the stdin ends. The host reads and drops what the task leaves
    # unread until this side closes. The request write still fails when
    # socat has already exited, as it does when the connection fails, so
    # SIGPIPE is ignored around it, and the shell's own PIPE trap is put
    # back after it. A failed write ends the run as a closed connection.
    local forward=0 sock_out sock_in="" sock_pid="" stdin_fd="" feeder=""
    local sock_status=0 write_failed=0
    if [[ "$method" == "run" && ! -t 0 ]]; then
        forward=1
        request+=$'\x1e'stdin
        coproc __MIN_SOCK { exec socat -t 2000000000 - UNIX-CONNECT:/run/minenv_sock 2>/dev/null; }
        sock_pid="$__MIN_SOCK_PID"
        __min_arm_signals
        exec {sock_out}<&"${__MIN_SOCK[0]}" {sock_in}>&"${__MIN_SOCK[1]}" {stdin_fd}<&0
        eval "exec ${__MIN_SOCK[0]}<&- ${__MIN_SOCK[1]}>&-"
        local pipe_trap
        pipe_trap="$(trap -p PIPE)"
        trap '' PIPE
        printf '%s\n' "$request" 2>/dev/null >&"$sock_in" || write_failed=1
        if [[ -n "$pipe_trap" ]]; then
            eval "$pipe_trap"
        else
            trap - PIPE
        fi
        if (( write_failed )); then
            kill -TERM "$sock_pid" 2>/dev/null
        fi
    elif [[ "$method" == "run" ]]; then
        # A `run` reports its own broken stream below, so socat's warning
        # about a signal that ended it is noise. socat is the process
        # substitution itself, so `$!` is socat and the trap above can end
        # it.
        exec {sock_out}< <(exec socat -,ignoreeof UNIX-CONNECT:/run/minenv_sock 2>/dev/null <<<"$request")
        sock_pid=$!
        __min_arm_signals
    else
        # Other methods print no line of their own when the connection
        # fails, so socat's error stays on stderr.
        exec {sock_out}< <(printf '%s\n' "$request" | socat -,ignoreeof UNIX-CONNECT:/run/minenv_sock)
    fi

    # Local, so a `set_env:line:...` writes the shell's `line` and the next
    # read does not overwrite it.
    local line
    while IFS= read -r line; do
        local tag="${line%%:*}"
        local rest="${line#*:}"
        case "$tag" in
            msg)
                printf '%s\n' "$rest"
                ;;
            err)
                # A line for stderr: the task's own stderr and min's notes
                # about the run, so stdout carries only the task's output.
                printf '%s\n' "$rest" >&2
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
            stdin)
                # The task starts: copy this command's stdin to it. The
                # copy's end closes the connection's sending side, so the
                # task reads EOF. The copy keeps only its stdout as the
                # sending side, and none of this shell's other copies, so
                # its exit is the last close socat waits for.
                if [[ "$forward" -eq 1 && -z "$feeder" ]]; then
                    __min_defer_signals
                    cat <&"$stdin_fd" >&"$sock_in" {sock_in}>&- {sock_out}<&- {stdin_fd}<&- &
                    feeder=$!
                    __min_arm_signals
                    exec {sock_in}>&-
                    sock_in=""
                fi
                ;;
            done)
                break
                ;;
            exit)
                # The task's own exit code, which this command exits with.
                relayed="$rest"
                break
                ;;
            error)
                printf 'error:%s\n' "$rest" >&2
                error="true"
                # A `run` refusal is followed by the `exit:` line that gives
                # its exit code. Read on to it.
                if [[ "$method" != "run" ]]; then
                    break
                fi
                ;;
        esac
    done <&"$sock_out"

    if [[ "$method" == "run" ]]; then
        trap - INT TERM HUP
    fi

    if [[ "$forward" -eq 1 ]]; then
        # The run ended: stop the copy of a stdin the task did not read to
        # its end, and close the connection.
        if [[ -n "$feeder" ]]; then
            { kill "$feeder"; wait "$feeder"; } 2>/dev/null
        fi
        if [[ -n "$sock_in" ]]; then
            exec {sock_in}>&-
        fi
        exec {stdin_fd}<&- {sock_out}<&-
        wait "$sock_pid" 2>/dev/null
        sock_status=$?
    else
        exec {sock_out}<&-
    fi


    if [[ ${#env_pairs[@]} -gt 0 ]]; then
        echo ""
        echo "Run the following to apply environment variables in your current shell:"
        echo "  export ${env_pairs[*]}"
    fi

    if [[ "$relayed" =~ ^[0-9]{1,3}$ ]] && (( 10#$relayed <= 255 )); then
        return "$((10#$relayed))"
    fi
    # A `run` always ends with an `exit:` line. A stream that ends without
    # one is a failure of min, not of the task, so it exits 125.
    # SIGINT or SIGTERM that ends socat, as Ctrl-C does, also ends the
    # stream. That is not a failure of min, so it prints no line, and the
    # helper exits with 128 + signal, as the shell does. Another signal,
    # such as SIGKILL or SIGPIPE, is a broken stream like any other.
    if [[ "$method" == "run" ]]; then
        if [[ "$forward" -eq 0 && -n "$sock_pid" ]]; then
            wait "$sock_pid" 2>/dev/null
            sock_status=$?
        fi
        if (( write_failed == 0 && (sock_status == 130 || sock_status == 143) )); then
            return "$sock_status"
        fi
        if [[ "$error" != "true" ]]; then
            echo "error: the connection closed before the task reported its exit status" >&2
        fi
        return 125
    fi
    if [[ "$error" == "true" ]]; then
        return 1
    fi
}

# Escapes one item of a `run` request into `__min_item`: a backslash, a
# newline, a carriage return and the two separators each become a backslash
# pair, so the request stays on one line. The host's `unescape_run_item`
# reverses it.
__min_run_item() {
    local bs='\'
    local v="$1"
    v="${v//"$bs"/"$bs$bs"}"
    v="${v//$'\n'/"${bs}n"}"
    v="${v//$'\r'/"${bs}c"}"
    v="${v//$'\x1f'/"${bs}u"}"
    v="${v//$'\x1e'/"${bs}r"}"
    __min_item="$v"
}

# Writes the data of a `run` request: `$PWD`, then the task name and each
# argument, then each exported variable as NAME=value. A 0x1e byte separates
# the three groups and a 0x1f byte separates the items in a group.
__min_run_request() {
    local us=$'\x1f' rs=$'\x1e'
    local __min_item out sep="" arg name
    __min_run_item "$PWD"
    out="$__min_item$rs"
    for arg in "$@"; do
        __min_run_item "$arg"
        out+="$sep$__min_item"
        sep="$us"
    done
    out+="$rs"
    sep=""
    while IFS= read -r name; do
        __min_run_item "$name=${!name}"
        out+="$sep$__min_item"
        sep="$us"
    done < <(compgen -e 2>/dev/null)
    printf '%s' "$out"
}

min_search() {
    local term="$1"
    if __min_is_help_flag "$term"; then
        __min_usage search
        return 0
    fi
    if [[ -z "$term" ]]; then
        __min_usage search >&2
        return 1
    fi

    __min_rpc "search" "$term"
}

min_patched_pkg() {
    local pkg="$1"
    if __min_is_help_flag "$pkg"; then
        __min_usage patched-build
        return 0
    fi
    if [[ -z "$pkg" || "$pkg" == -* ]]; then
        __min_usage patched-build >&2
        return 1
    fi

    __min_rpc "patched-pkg" "$pkg"
}

min_add() {
    local flag="$1"

    if __min_has_help_flag "$@"; then
        __min_usage add
        return 0
    fi

    # With no flag, `min add` is `min add --box`.
    if [[ -z "$flag" || "$flag" != --* ]]; then
        flag="--box"
    else
        shift
    fi

    if [[ -z "$1" ]]; then
        __min_usage add >&2
        return 1
    fi

    # The request for --box is named `add-session`. `--session` is the 0.8
    # spelling of --box.
    local prefix
    case "$flag" in
        --box)       prefix="add-session"   ;;
        --session)
            if [[ "$__min_refuses_old_spellings" == 1 ]]; then
                echo "min add --session is now --box. Run min add --box $*" >&2
                return 2
            fi
            echo "min add --session is now --box. min add --box $* does the same. 0.9 removes --session." >&2
            prefix="add-session"
            ;;
        --build)     prefix="add-build"     ;;
        --runtime)   prefix="add-runtime"   ;;
        --task)      prefix="add-task"      ;;
        *)
            echo "error: unknown flag '$flag'. Expected --box, --build, --runtime or --task." >&2
            return 1
            ;;
    esac

    __min_rpc "$prefix" "$@"
}

min_run() {
    if __min_is_help_flag "$1"; then
        __min_usage run
        return 0
    fi
    if [[ $# -eq 0 ]]; then
        __min_usage run >&2
        return 1
    fi
    __min_rpc "run" "$(__min_run_request "$@")"
}

min_task() {
    local subcmd="$1"
    shift

    if __min_is_help "$subcmd"; then
        __min_usage task
        return 0
    fi

    case "$subcmd" in
        run)
            min_run "$@"
            ;;
        "")
            __min_usage task >&2
            return 1
            ;;
        *)
            echo "error: unknown subcommand '$subcmd'. Expected 'run'" >&2
            __min_usage task >&2
            return 1
            ;;
    esac
}

min_package() {
    local subcmd="$1"
    shift

    if __min_is_help "$subcmd"; then
        __min_usage package
        return 0
    fi

    case "$subcmd" in
        patched-build)
            min_patched_pkg "$@"
            ;;
        build)
            echo "error: min package build is not available in the box of a running task. Run it in a box that min box start started." >&2
            return 1
            ;;
        search)
            min_search "$@"
            ;;
        add)
            min_add "$@"
            ;;
        "")
            __min_usage package >&2
            return 1
            ;;
        *)
            echo "error: unknown subcommand '$subcmd'. Expected 'add', 'search', or 'patched-build'" >&2
            __min_usage package >&2
            return 1
            ;;
    esac
}

min_check() {
    if __min_has_help_flag "$@"; then
        __min_usage check
        return 0
    fi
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
        -h|--help|help)
            __min_usage
            exit 0
            ;;
        *)
            __min_usage >&2
            exit 1
            ;;
    esac
fi
