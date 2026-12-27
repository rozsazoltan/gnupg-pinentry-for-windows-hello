#!/bin/sh
set -eu

usage() {
    echo "Usage: sh install-wsl.sh [--force] [windows-gitconfig-path]"
    echo "Example: sh install-wsl.sh 'C:\\Users\\you\\gitconfig'"
}

force=0
windows_dir=""
for arg in "$@"; do
    case "$arg" in
        -h|--help)
            usage
            exit 0
            ;;
        -f|--force)
            force=1
            ;;
        -*)
            echo "Unknown option: $arg" >&2
            usage >&2
            exit 2
            ;;
        *)
            if [ -n "$windows_dir" ]; then
                echo "Too many arguments." >&2
                usage >&2
                exit 2
            fi
            windows_dir=$arg
            ;;
    esac
done

if [ -z "$windows_dir" ]; then
    cmd_exe=/mnt/c/Windows/System32/cmd.exe
    if [ ! -x "$cmd_exe" ]; then
        cmd_exe=$(command -v cmd.exe 2>/dev/null || true)
    fi
    if [ -z "$cmd_exe" ] || [ ! -x "$cmd_exe" ]; then
        echo "cmd.exe is unavailable; pass the Windows gitconfig folder as the first argument." >&2
        exit 1
    fi
    windows_profile=$("$cmd_exe" /d /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r\n')
    if [ -z "$windows_profile" ]; then
        echo "Could not detect the Windows user profile; pass the Windows gitconfig folder as the first argument." >&2
        exit 1
    fi
    windows_dir="$windows_profile\\gitconfig"
fi

to_wsl_path() {
    case "$1" in
        /*)
            printf '%s\n' "$1"
            ;;
        *)
            if command -v wslpath >/dev/null 2>&1; then
                wslpath -u "$1"
            else
                drive=$(printf '%s' "$1" | cut -c1 | tr '[:upper:]' '[:lower:]')
                rest=$(printf '%s' "$1" | cut -c3- | tr '\\' '/')
                printf '/mnt/%s/%s\n' "$drive" "$rest"
            fi
            ;;
    esac
}

target=$(to_wsl_path "$windows_dir")
for name in .gitconfig-wsl .gitconfig-global .gitconfig-identity; do
    if [ ! -f "$target/$name" ]; then
        echo "Missing $target/$name. Run the Windows installer first or pass the Windows gitconfig folder." >&2
        exit 1
    fi
done

ensure_link() {
    link_path=$1
    link_target=$2
    if [ -L "$link_path" ]; then
        current=$(readlink "$link_path" || true)
        if [ "$current" = "$link_target" ]; then
            echo "Already linked: $link_path -> $link_target"
            return 0
        fi
        if [ "$force" -ne 1 ]; then
            echo "Refusing to replace symlink $link_path -> $current. Use --force to replace it." >&2
            exit 1
        fi
        ln -sfn "$link_target" "$link_path"
        echo "Linked $link_path -> $link_target"
    elif [ -e "$link_path" ]; then
        echo "Refusing to replace existing file or directory: $link_path. Move it first." >&2
        exit 1
    else
        ln -s "$link_target" "$link_path"
        echo "Linked $link_path -> $link_target"
    fi
}

ensure_link "$HOME/gitconfig" "$target"
ensure_link "$HOME/.gitconfig" "gitconfig/.gitconfig-wsl"
