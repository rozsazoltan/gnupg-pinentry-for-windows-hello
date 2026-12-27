#!/bin/sh
set -eu

usage() {
    echo "Usage: sh install-wsl.sh [windows-gitconfig-path]"
    echo "Example: sh install-wsl.sh 'C:\\Users\\you\\gitconfig'"
}

case "${1:-}" in
    -h|--help)
        usage
        exit 0
        ;;
    "")
        windows_dir=""
        ;;
    *)
        windows_dir=$1
        ;;
esac

if [ -z "$windows_dir" ]; then
    if ! command -v cmd.exe >/dev/null 2>&1; then
        echo "cmd.exe is unavailable; pass the Windows gitconfig folder as the first argument." >&2
        exit 1
    fi
    windows_profile=$(cmd.exe /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r\n')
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

dir_link="$HOME/gitconfig"
file_link="$HOME/.gitconfig"

if [ -L "$dir_link" ]; then
    current=$(readlink "$dir_link" || true)
    if [ "$current" = "$target" ]; then
        echo "Already linked: $dir_link -> $target"
    else
        ln -sfn "$target" "$dir_link"
        echo "Linked $dir_link -> $target"
    fi
elif [ -e "$dir_link" ]; then
    echo "Refusing to replace existing file or directory: $dir_link. Move it first." >&2
    exit 1
else
    ln -s "$target" "$dir_link"
    echo "Linked $dir_link -> $target"
fi

if [ -L "$file_link" ]; then
    ln -sfn "gitconfig/.gitconfig-wsl" "$file_link"
    echo "Linked $file_link -> gitconfig/.gitconfig-wsl"
elif [ -e "$file_link" ]; then
    echo "Refusing to replace existing file: $file_link. Move it first." >&2
    exit 1
else
    ln -s "gitconfig/.gitconfig-wsl" "$file_link"
    echo "Linked $file_link -> gitconfig/.gitconfig-wsl"
fi
