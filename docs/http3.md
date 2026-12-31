# What the RFCs ask of HTTP/3, and what holds it

Every MUST and MUST NOT that binds a client, a server or an intermediary, by
section: what it asks, and the test that holds it. Tests are named with their
file under `src/`. "No test" says that the code does it and no test shows it.
What uplink does otherwise than asked is under
[What differs](#what-differs).

Some things uplink never does, and their rules are met by that:

- **Push.** A client allows none and a server makes none. What a peer sends of it
  is refused, each with the code its rule names.
- **Other schemes than `https`.** A client goes to no other origin over HTTP/3.
- **Tunnels to TCP.** A server gives a `CONNECT` to its handler, and what the
  handler connects to is the handler's to close. `ReverseProxy` answers a plain
  `CONNECT` with a 501.

## RFC 9114, HTTP/3

### Connections (§3)

| § | Asks | Held by |
|---|---|---|
| 3.1, 3.3 | the certificate is checked for the origin's name, and a connection serves no origin it was not checked for | `h3_test.zig`: "a connection goes where it is told to, and the certificate is asked for the origin's name"; `h3_ways_test.zig`: "a place that does not speak for the origin is asked once, and forgotten" |
| 3.1.2 | no request for another scheme unless the server is known to take it | no test |
| 3.2 | the server's name goes in the handshake | `h3_test.zig`: "a connection goes where it is told to, and the certificate is asked for the origin's name" |
| 3.2, 6.2.1, 7.2.4 | SETTINGS come first on the one control stream, once | `wire/h3/Connection.zig`: "two ends say their settings, and a head that comes again goes in fewer bytes"; `wire/h3/Control.zig`: "the settings come first and once, and what follows is read as it comes" |

### Requests and answers (§4)

| § | Asks | Held by |
|---|---|---|
| 4.1 | one request on a stream; frames in their order, else H3_FRAME_UNEXPECTED | `wire/h3/Incoming.zig`: "a frame out of its place is refused" |
| 4.1 | nothing follows the final answer | `wire/h3/Incoming.zig`: "malformed heads and trailers are refused" |
| 4.1 | no Transfer-Encoding | `wire/message.zig`: "lines become fields, lower case, a connection's own left out" |
| 4.1 | each side ends the stream after its message, and the client without waiting for the answer | no test of its own |
| 4.1 | a whole answer is kept though the request was stopped | `h3_rules_test.zig`: "an answer that is whole is the request's, though the server wanted no more of the body" |
| 4.1.1 | H3_REQUEST_REJECTED for a request nothing was done with, and from a server alone | `h3_rules_test.zig`: "a request that comes once a server takes no more is rejected, and the one before it answered" |
| 4.1.2 | a malformed message is an H3_MESSAGE_ERROR of its stream, is not accepted and not passed on | `wire/h3/Incoming.zig`: "malformed heads and trailers are refused", "a body is as long as its head declared"; `wire/h3/frame.zig`: "every error has a code of its own" |
| 4.2, 10.3 | names in lower case, names and values of allowed characters | `wire/message.zig`: "a request block is checked as RFC 9113 and RFC 9114 ask", "a request's pseudo-fields hold what a field may, and its scheme and protocol are tokens", "a field value a block may hold is one h1's writer sends, at either end and inside" |
| 4.2 | no field of a connection's own, and `te` with `trailers` alone | `wire/message.zig`: "a request block is checked as RFC 9113 and RFC 9114 ask", "lines become fields, lower case, a connection's own left out" |
| 4.2 | an intermediary removes them | `reverse_proxy_test.zig`: "a request goes upstream under the upstream's path, its connection's fields left behind and Forwarded added", "a streamed answer comes back streamed, with its trailer and without its connection's fields" |
| 4.2.1 | cookies in pieces are joined | `wire/message.zig`: "a request's cookie fields are kept as one, where the first was"; `reverse_proxy_test.zig`: "a Cookie sent in pieces goes upstream as one field, where the first piece was" |
| 4.3 | pseudo-fields: those defined, each on its side, before the others, none in a trailer | `wire/message.zig`: "a request block is checked as RFC 9113 and RFC 9114 ask", "a response block has its status alone among the pseudo-fields", "a request's pseudo-fields are put first, those it has, and read back" |
| 4.3.1 | one `:method`, `:scheme` and `:path`, the path not empty | `wire/message.zig`: "a request block is checked as RFC 9113 and RFC 9114 ask", "a :path begins with a slash, but for the asterisk of an OPTIONS" |
| 4.3.1 | a host in `:authority` or `Host`, not empty, the same in both, without userinfo | `h3_test.zig`: "a request names its host once, by :authority or Host or both alike, and is a 400 otherwise" |
| 4.3.1 | an intermediary writes a Host towards HTTP/1.1 | `reverse_proxy_test.zig`: "a request goes upstream under the upstream's path, its connection's fields left behind and Forwarded added" |
| 4.3.2 | an answer has a `:status` | `wire/message.zig`: "a response block has its status alone among the pseudo-fields" |
| 4.4 | a `CONNECT` has `:method` and `:authority` alone | `wire/message.zig`: "a request block is checked as RFC 9113 and RFC 9114 ask" |
| 4.4 | DATA alone on its stream, else H3_FRAME_UNEXPECTED | `wire/h3/Incoming.zig`: "a frame out of its place is refused", "responses: interim ones first, no body where there is none, and a tunnel after a CONNECT" |

### The end of a connection (§5)

| § | Asks | Held by |
|---|---|---|
| 5.2 | no new request after the peer's GOAWAY | `wire/h3/Connection.zig`: "a server leaves in two steps, and a client learns which requests may go again" |
| 5.2, 7.2.6 | a GOAWAY never grows and names a request, else H3_ID_ERROR | `wire/h3/Control.zig`: "a GOAWAY never grows and a MAX_PUSH_ID never shrinks", "a frame that may not stand on a control stream, or not from this peer, is refused" |
| 5.4 | without a GOAWAY a request that was sent may have been processed | `h3_test.zig`: "a server that ends at any moment fails its request or has answered it, and nothing is left" |

### Streams (§6)

| § | Asks | Held by |
|---|---|---|
| 6.1 | a client refuses a bidirectional stream of the server's | no test; see [What differs](#what-differs) |
| 6.2 | the peer may open three unidirectional streams at least | no test; it may open eight |
| 6.2, 6.2.3, 9 | a stream of an unknown type is stopped, and is no error | `wire/h3/Connection.zig`: "streams that are of no use are passed over, so many between two requests" |
| 6.2 | a stream that ends before its type is no error | `wire/h3/Connection.zig`: "the three streams of a peer may not end, and one that said nothing may" |
| 6.2.1 | another first frame is H3_MISSING_SETTINGS | `wire/h3/Control.zig`: "a control stream that begins with another frame is refused" |
| 6.2.1 | a second control stream is H3_STREAM_CREATION_ERROR | `wire/h3/Streams.zig`: "each of the three streams comes once, and an unknown one any number of times" |
| 6.2.1 | the control stream stays open, else H3_CLOSED_CRITICAL_STREAM | `wire/h3/Connection.zig`: "the three streams of a peer may not end, and one that said nothing may"; `h3_rules_test.zig`: "a client that wants no more of a server's own streams ends the connection" |
| 4.6, 6.2.2 | a push stream is H3_STREAM_CREATION_ERROR at a server and H3_ID_ERROR at a client | `wire/h3/Streams.zig`: "a push stream is refused by either end, for its own reason" |

### Frames (§7)

| § | Asks | Held by |
|---|---|---|
| 7.1, 10.8 | a frame is as long as its fields, else H3_FRAME_ERROR | `wire/h3/Control.zig`: "a frame that may not stand on a control stream, or not from this peer, is refused" |
| 7.1 | a stream that ends within a frame is H3_FRAME_ERROR | `wire/h3/Incoming.zig`: "a body is as long as its head declared" |
| 7.2.1, 7.2.2, 7.2.5 | DATA, HEADERS and PUSH_PROMISE on a control stream are H3_FRAME_UNEXPECTED | `wire/h3/Control.zig`: "a frame that may not stand on a control stream, or not from this peer, is refused" |
| 7.2.3 to 7.2.7 | CANCEL_PUSH, SETTINGS, GOAWAY and MAX_PUSH_ID on a request's stream are H3_FRAME_UNEXPECTED | `wire/h3/Incoming.zig`: "a frame out of its place is refused" |
| 7.2.3 | CANCEL_PUSH for a push there is none of is H3_ID_ERROR | `wire/h3/Control.zig`: "a frame that may not stand on a control stream, or not from this peer, is refused" |
| 7.2.4 | a second SETTINGS is H3_FRAME_UNEXPECTED | `wire/h3/Control.zig`: "a frame that may not stand on a control stream, or not from this peer, is refused" |
| 7.2.4, 7.2.4.1 | a setting twice, or one of HTTP/2's, is H3_SETTINGS_ERROR; unknown ones are passed over | `wire/h3/Settings.zig`: "settings HTTP/3 does not have, twice given or out of range are refused, and unknown ones passed over" |
| 7.2.4.2 | nothing is sent that the peer's settings refuse | `wire/h3/Connection.zig`: "a head larger than the peer takes is not written, nor one there is no room for"; `h3_test.zig`: "a client sends no head larger than the server says it takes, and the connection stays"; `h3_ws_test.zig`: "an extended CONNECT to a server whose settings take none is refused with nothing sent" |
| 7.2.4.2 | SETTINGS wait for nothing from the peer | no test of its own |
| 7.2.4.2 | early data (0-RTT) goes by the settings the client remembers, or by the defaults: a client goes by the defaults, whatever it was told the last time | `h3_early_test.zig`: "a request that goes ahead of the handshake is answered a round trip sooner, and its handler knows" |
| 7.2.4.2 | a server takes early data only under settings that take back nothing of what it said before: this one under the same alone | `h3_early_test.zig`: "a server whose settings are others since takes nothing early" |
| 7.2.4.2 | settings that take back what early data relied on are H3_SETTINGS_ERROR | nothing takes back a default; for a client that remembers more, `wire/h3/Settings.zig`: "settings that take back what early data relied on are refused" |
| 7.2.5 | PUSH_PROMISE is H3_ID_ERROR at a client that allowed none, H3_FRAME_UNEXPECTED at a server | `wire/h3/Incoming.zig`: "a frame out of its place is refused" |
| 7.2.7 | MAX_PUSH_ID is a client's, and never shrinks | `wire/h3/Control.zig`: "a frame that may not stand on a control stream, or not from this peer, is refused", "a GOAWAY never grows and a MAX_PUSH_ID never shrinks" |
| 7.2.8 | HTTP/2's frames are H3_FRAME_UNEXPECTED | `wire/h3/Control.zig`: "a frame that may not stand on a control stream, or not from this peer, is refused"; `wire/h3/Incoming.zig`: "a frame out of its place is refused" |
| 7.2.8, 9 | reserved and unknown frames are passed over | `wire/h3/Incoming.zig`: "a request with a body in pieces, unknown frames between, and trailers"; `wire/h3/frame.zig`: "the reserved numbers are the RFC's, and HTTP/2's frames are known for what they are" |

### Errors and compression (§8, §10)

| § | Asks | Held by |
|---|---|---|
| 8 | an unknown code counts as H3_NO_ERROR | no test |
| 10.6 | what is secret is not compressed beside what others choose | `reverse_proxy_test.zig`: "a field that came never to be put in a table goes on so, both ways, in the head and in the trailer" |
| 10.9 | what RFC 8470 asks against early data sent twice: a client sends early only what may be repeated, and what is answered with a 425 goes again after the handshake | `h3_early_test.zig`: "nothing goes ahead but what the caller said may, and all of which can go again", "a 425 to a request that went ahead has it go once more, and any other is handed over" |
| 10.9 | and a server refuses a copy, waits for the handshake or answers with a 425 | `h3_early_test.zig`: "a request waits for its client's handshake, but where its handler takes early ones or waits by itself", "a request of a client that never proves to be there reaches no handler but one that takes such", "a request ahead of its handshake is no proxy's before that is done, whatever its field says", "nothing is taken early of a client that does not prove its address, and it has what it takes the next time"; a copy is refused by jumpgate, whose tests hold it |
| 10.9 | an intermediary says of a request that it was early, and passes none on so but to an origin that is said to know it | `h3_proxy_test.zig`: "a request that came ahead of its client's handshake goes on as one, and what the upstream refuses comes again"; `reverse_proxy_test.zig`: "a request an earlier proxy took early goes on where the upstream knows of it, and its 425 comes back" |

A client puts `authorization`, `cookie` and `proxy-authorization` in no table. Other
fields are named by the program (`never_index`), and a server compresses bodies only
when told to: whether an answer has a secret beside what a client chose is the
program's to know.

## RFC 9204, QPACK

All in `wire/qpack.zig` where no other file is named.

| § | Asks | Held by |
|---|---|---|
| 2.1, 2.2 | fields stay in their order | "RFC 9204 appendix B: the examples read, with the table and the answers the RFC gives", "fuzz: however the streams are delayed, no section waits and each reads as it was written" |
| 2.1.1, 3.2.2, 4.3.1 | no entry still referred to is evicted | "no entry a section refers to is evicted before the section is acknowledged" |
| 2.1.2 | an encoder has no more streams wait than allowed: this one has none wait | "fuzz: however the streams are delayed, no section waits and each reads as it was written" |
| 2.1.2 | more streams that wait than allowed are QPACK_DECOMPRESSION_FAILED | "more streams that wait than were allowed are refused, and one given up makes room" |
| 2.2.1, 2.2.3, 3.1, 4.5.1.1, 4.5.1.2 | a section whose counts or references cannot be is QPACK_DECOMPRESSION_FAILED | "a section that breaks the RFC is refused" |
| 2.2.2.1 | a section that used the table is acknowledged | "RFC 9204 appendix B: the examples read, with the table and the answers the RFC gives", "a section past the caller's room is acknowledged, and leaves the decoder as good as it was" |
| 2.2.3, 3.1, 3.2.2, 4.3.1 | an instruction for no entry, an entry larger than the table and a capacity past the limit are QPACK_ENCODER_STREAM_ERROR | "an encoder stream that breaks the RFC is refused" |
| 3.2 | an entry may be there twice | "RFC 9204 appendix B: the examples read, with the table and the answers the RFC gives" |
| 3.2.3 | the table is within the peer's limit | "a decoder stream that breaks the RFC is refused, and a limit that changes" |
| 3.2.3 | ahead of the handshake (0-RTT) the limit is the one remembered, or 0 as it is here, and the server's is the same as before | `h3_early_test.zig`: "a request that goes ahead of the handshake is answered a round trip sooner, and its handler knows", "a server whose settings are others since takes nothing early" |
| 3.2.3 | with a limit of 0 no instruction is sent | "an encoder whose peer allows no table sends no instruction, and its fields as they are" |
| 4.1.1 | integers of 62 bits are read | `wire/prefixed.zig`: "every integer of 62 bits is written and read, whatever its prefix" |
| 4.2 | one encoder and one decoder stream each way, that stay open | `wire/h3/Streams.zig`: "each of the three streams comes once, and an unknown one any number of times"; `wire/h3/Connection.zig`: "the three streams of a peer may not end, and one that said nothing may"; `h3_rules_test.zig`: "a client that wants no more of a server's own streams ends the connection" |
| 4.2 | the peer may open its two whatever the settings | no test |
| 4.4.1, 4.4.3 | an acknowledgment of nothing, and an increment of 0 or past what was sent, are QPACK_DECODER_STREAM_ERROR | "a decoder stream that breaks the RFC is refused, and a limit that changes" |
| 4.5.4 | a field never indexed is written as a literal | "a field never indexed stays so, and leaves nothing in either table" |
| 4.5.4, 7.1.3 | and an intermediary passes it on so, over HTTP/2 too | `reverse_proxy_test.zig`: "a field that came never to be put in a table goes on so, both ways, in the head and in the trailer"; `wire/message.zig`: "a field never to be put in a table stays one in its copy, and one that is named becomes one" |
| 7.4 | a value too large to read is an error | "an encoder stream that breaks the RFC is refused"; see [What differs](#what-differs) |

## RFC 9218, priorities

| § | Asks | Held by |
|---|---|---|
| 2.1 | HTTP/2's SETTINGS_NO_RFC7540_PRIORITIES is 0 or 1 | no test; uplink sends none, and goes by no RFC 7540 priority |
| 4 | what is unknown or out of range in a `Priority` is passed over | `wire/priority.zig`: "a priority is read, with what it does not know passed over" |
| 7.1 | HTTP/2's PRIORITY_UPDATE goes beside the streams, names a request and comes from a client, else PROTOCOL_ERROR | `wire/h2/Connection.zig`: "a PRIORITY_UPDATE names a request, from a client and beside every stream, or ends the connection" |
| 7.1 | it names no more streams than may be open | see [What differs](#what-differs) |
| 7.2 | HTTP/3's comes on the client's control stream, else H3_FRAME_UNEXPECTED | `wire/h3/Control.zig`: "a frame that may not stand on a control stream, or not from this peer, is refused"; `wire/h3/Incoming.zig`: "a frame out of its place is refused" |
| 7.2 | it names a request the client may open, else H3_ID_ERROR | `wire/h3/Control.zig`: "a frame that may not stand on a control stream, or not from this peer, is refused"; `h3_priority_test.zig`: "a priority of an answer that is over changes nothing, and one of a request nobody may make ends the connection" |

uplink's client sends its priority as a field, and no PRIORITY_UPDATE.

## RFC 9220 and RFC 8441, extended CONNECT

RFC 9220 takes its rules from RFC 8441, whose sections these are.

| § | Asks | Held by |
|---|---|---|
| 3 | SETTINGS_ENABLE_CONNECT_PROTOCOL is 0 or 1 | `wire/h3/Settings.zig`: "settings HTTP/3 does not have, twice given or out of range are refused, and unknown ones passed over" |
| 3 | it is not taken back: HTTP/3 has one SETTINGS | `wire/h3/Control.zig`: "the settings come first and once, and what follows is read as it comes" |
| 4 | `:protocol` comes with `:scheme` and `:path` | `wire/h3/Incoming.zig`: "extended CONNECT is taken where it was offered, and is malformed where not" |
| 4 | it opens no tunnel to the authority | `h3_ws_test.zig`: "WebSockets over HTTP/3 converse as streams of one connection, and either side closes one" |
| 5 | a WebSocket is asked for as `websocket`, over `https` for `wss`, without the fields of an Upgrade | `h3_ws_test.zig`: "WebSockets over HTTP/3 converse as streams of one connection, and either side closes one" |

## RFC 9297, datagrams and capsules

| § | Asks | Held by |
|---|---|---|
| 2 | a datagram for a request that has no use for any ends that request with H3_DATAGRAM_ERROR | `h3_datagram_test.zig`: "a datagram for a request that has no use for any gives that one up alone, also when it comes first"; see [What differs](#what-differs) |
| 2.1 | an id no stream has, or none at all, is H3_DATAGRAM_ERROR for the connection | `wire/h3/Datagram.zig`: "a datagram without an id, or with one no stream has, is refused"; `h3_datagram_test.zig`: "a datagram that says no stream, or one its client may not open, ends the connection" |
| 2.1 | none is sent once this end's side is over | `h3_datagram_test.zig`: "none goes to a client that wants no more of its answer" |
| 2.1 | one that comes after the peer's side is over is dropped | no test of its own |
| 2.1 | one that comes before its stream is kept for it or dropped | `h3_datagram_test.zig`: "a datagram that overtakes its request is kept for it" |
| 2.1.1 | SETTINGS_H3_DATAGRAM is 0 or 1, else H3_SETTINGS_ERROR | `wire/h3/Settings.zig`: "settings HTTP/3 does not have, twice given or out of range are refused, and unknown ones passed over" |
| 2.1.1 | none is sent in QUIC until both ends said 1 | `h3_datagram_test.zig`: "where one end takes no datagrams beside the stream they go on it" |
| 2.1.1 | a server that takes early data (0-RTT) says no less than when it gave the ticket | `h3_early_test.zig`: "a server whose settings are others since takes nothing early" |
| 2.1.1 | a client that remembers the setting checks that | a client remembers none, and sends no datagram ahead of the handshake |
| 3.2 | a capsule of an unknown type is passed over | see below |
| 3.2 | no Content-Length, Content-Type or Transfer-Encoding, and no 204, 205 or 206, else the message is malformed | `capsules_test.zig`: "a request for another protocol, or for none, is refused", "an answer that describes content, or has a status of content, opens no stream of capsules" |
| 3.3 | a stream that ends within a capsule is incomplete | `capsules_test.zig`: "a stream that ends within a capsule is told from one that ends between two" |
| 3.4 | `Capsule-Protocol` is a boolean; another value counts as none, and its parameters are passed over | `wire/capsule.zig`: "Capsule-Protocol counts as a boolean that is true, and as nothing else" |
| 3.4 | it goes on a 101 or a 2xx alone | no test of its own |
| 3.5 | an intermediary makes no datagrams of capsules unless it knows them for such | `ReverseProxy` passes a stream's bytes as they are, and makes none |

`capsules.Conn` gives the program every capsule but a datagram by its type, as only
the program knows which types its protocol has. The program passes over those it
does not know, also where one is larger than an end reads whole
(`error.CapsuleTooLarge`, after which the next is read), and checks that the value
of one it knows is as its type has it.

## What differs

- **A server's bidirectional stream** (RFC 9114 §6.1). A client allows none in QUIC
  itself, so a server that opens one ends the connection with QUIC's
  STREAM_LIMIT_ERROR, not with H3_STREAM_CREATION_ERROR.
- **A value too large for QPACK on a request's stream** (RFC 9204 §7.4) ends the
  connection, where a stream error is asked. RFC 9114 §8 lets an end do so.
- **How many streams HTTP/2's PRIORITY_UPDATE names ahead** (RFC 9218 §7.1) is not
  counted. Nothing is kept for any of them.
- **Datagrams nobody listens for** (RFC 9297 §2). A connection looks at the datagrams
  that came while one of its requests takes some. Where none does, those that come
  are dropped in QUIC, and the request they name goes on.
