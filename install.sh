#!/bin/sh
set -eu

repo="qvkap/xmppontg"
bin_name="xmpp_tg"
url="https://github.com/${repo}/releases/latest/download/${bin_name}"

install_dir="/usr/bin"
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
if [ "$(id -u)" -eq 0 ]; then
    mv "${tmp_file}" "${install_dir}/${bin_name}"
elif command -v doas >/dev/null 2>&1; then
    doas mv "${tmp_file}" "${install_dir}/${bin_name}"
elif command -v sudo >/dev/null 2>&1; then
    sudo mv "${tmp_file}" "${install_dir}/${bin_name}"
else
    install_dir="${HOME}/.local/bin"
    mkdir -p "${install_dir}"
    mv "${tmp_file}" "${install_dir}/${bin_name}"
fi

printf 'installed %s/%s\n' "${install_dir}" "${bin_name}"
