#!/bin/sh
set -eu

repo="qvkap/xmppontg"
bin_name="xmpp_tg"
url="https://github.com/${repo}/releases/latest/download/${bin_name}"

if [ "$(id -u)" -eq 0 ]; then
    install_dir="/usr/local/bin"
else
    install_dir="${HOME}/.local/bin"
fi

mkdir -p "${install_dir}"
tmp_file="$(mktemp)"
trap 'rm -f "${tmp_file}"' EXIT

printf 'downloading %s...\n' "${url}"
if command -v curl >/dev/null 2>&1; then
    curl -fsSL "${url}" -o "${tmp_file}"
elif command -v wget >/dev/null 2>&1; then
    wget -qO "${tmp_file}" "${url}"
else
    printf 'error: curl or wget required\n' >&2
    exit 1
fi

chmod +x "${tmp_file}"
mv "${tmp_file}" "${install_dir}/${bin_name}"
printf 'installed %s/%s\n' "${install_dir}" "${bin_name}"
