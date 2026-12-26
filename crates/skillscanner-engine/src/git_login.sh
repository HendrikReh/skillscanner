# Git appends the operation to the invocation of login. Never approve or erase
# credentials on the user's behalf. Discard challenge fields supplied by the server.
login() {
    test "$1" = get || return 0
    protocol= host= path=
    while IFS= read -r line && test -n "$line"; do
        case "$line" in
            protocol=*) test -z "$protocol" || return 1; protocol=${line#protocol=} ;;
            host=*) test -z "$host" || return 1; host=${line#host=} ;;
            path=*) test -z "$path" || return 1; path=${line#path=} ;;
        esac
    done
    test "$protocol" = https &&
        test "$host" = "$SKILLSCANNER_LOGIN_HOST" &&
        test "$path" = "$SKILLSCANNER_LOGIN_PATH" || return 1

    # Only this child sees the user's Git configuration. It runs in the empty
    # temporary home, outside the user's checkout, and cannot prompt in a terminal.
    cd "$HOME" || return 1
    printf 'protocol=https\nhost=%s\npath=%s\n\n' "$host" "$path" |
        /usr/bin/env -i HOME="$SKILLSCANNER_LOGIN_HOME" PATH="$PATH" GIT_DIR=. \
            GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/usr/bin/false GCM_INTERACTIVE=never \
            "$SKILLSCANNER_LOGIN_GIT" -c credential.interactive=false credential fill |
        while IFS= read -r field; do
            case "$field" in
                username=*|password=*) printf '%s\n' "$field" ;;
            esac
        done
}
