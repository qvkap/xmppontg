# xmpp on tg

bridge xmpp on tg

## quick start

curl -fsSL https://raw.githubusercontent.com/qvkap/xmppontg/main/install.sh | sh

## `.config`

```ini
; telegram
tg_bot_token = 123456:ABCDEF...
tg_api_base =
tg_chat_id = -1001234567890
tg_prefix_topic_tag = true
allowed_threads = general

; xmpp
xmpp_jid = bot@xmpp.chat
xmpp_password = yourpass
xmpp_muc_room = room@muc.xmpp.chat
xmpp_muc_password = yourpass
xmpp_nick = tg-bridge
xmpp_host =
xmpp_port = 5222

; routing
default_thread_id =
default_room = room@muc.xmpp.chat
strip_matched_tag = false

; hashtags (none #, null = #General)
hashtag.general =
hashtag.linux = 123

; rooms (room -> thread_id)
room.other@muc.xmpp.chat = 456

; threads (thread_id -> room or room|#tag)
thread.123 = room@muc.xmpp.chat|#linux
```
uses [inih](https://github.com/benhoyt/inih) thanks to Ben Hoyt

## commands

`/id` see your chat id and topic `thread_id`
`/version` see info bot

## build
depends : cc, make, pkg-config, libcurl, pthread, yyjson
build : `make`

licensed GPLv3 or later.
