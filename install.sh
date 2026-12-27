#!/bin/sh
set -eu

repo="qvkap/xmppontg"
bin_name="xmpp_tg"
url="https://github.com/${repo}/releases/latest/download/${bin_name}"

curl -fsSL "${url}" -o "/usr/bin/${bin_name}"
chmod +x "/usr/bin/${bin_name}"
printf 'installed /usr/bin/%s\n' "${bin_name}"
