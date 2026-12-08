# Local protocol research

This document records observations, not a protocol specification. The capture
used for the observations is private and is not included in this repository.

## Observed session

A Netatmo Smart Weather Station reported as hardware v4, firmware 300 opened a
TCP connection to a host returned by `nv2-namain.netatmo.net`, destination port
25050. The router captured both directions from the TCP handshake. A decoder
reassembled each direction and found no TCP sequence gaps or conflicting
overlaps in the captured payload. Checks apply to the observed session only.

Both streams parse completely as records with this candidate framing:

| Byte offset | Size | Observed meaning |
| --- | ---: | --- |
| 0 | 2 | Record identifier, interpreted as two raw bytes |
| 2 | 2 | Payload size, unsigned little-endian |
| 4 | variable | Opaque payload |

The first application records were:

| Order | Direction | Identifier | Payload bytes |
| ---: | --- | --- | ---: |
| 1 | Server → station | `0300` | 20 |
| 2 | Station → server | `0604` | 0 |
| 3 | Server → station | `e200` | 0 |
| 4 | Station → server | `e300` | 12 |
| 5 | Server → station | `0102` | 33 |
| 6 | Station → server | `0202` | 32 |
| 7 | Server → station | `0002` | 20 |
| 8 | Station → server | `0002` | 37 |

Subsequent records mostly use `0002`. Several large station-to-server
records have 896-byte payloads. The payloads look high-entropy, but this alone
cannot distinguish encryption, compression or another encoding. We do not know
what any record means, or whether the 33- and 32-byte fields are keys.

The server sends the first application record in this capture. Therefore an
offline replacement cannot be assumed to receive weather data by merely
listening: a compatible peer and session setup may be needed. That hypothesis
requires a controlled offline experiment and protocol analysis; do not redirect
or replay production traffic based only on this observation.

## Reproduction

Use `tools/netatmo_capture.py` and the instructions in the README. TCP stream
numbers are capture-local. The tool reports lengths and record identifiers only;
it does not print, decrypt, or interpret payloads.

A useful next step is obtaining the matching v4 / firmware 300 binary or a
read-only USB protocol trace from the official setup wizard. Whether the USB
interface exposes firmware, keys, or sensor readings is unknown. Avoid resetting
or reflashing the user's station when collecting evidence. Any firmware, trace,
key material, or capture may contain private data and should stay out of git.

## Preliminary periodic traffic

A separate 9-minute-32-second capture contains two station-to-server bursts
302.679 seconds apart. Each burst consists of TCP payloads
of 26, 24, 36, 97, 84 and 24 bytes in the same order. TCP segmentation can
vary and these lengths are not necessarily individual protocol records. The corresponding opaque payloads differ in all six records. Their
content and purpose have not been decoded; the resemblance and timing alone do
not prove that either burst contains meteorological measurements. A longer capture with more cycles is needed to validate periodicity.

A bytewise comparison of the six corresponding opaque record payloads (267
bytes in total) found one byte equal at the same offset and no matching aligned
16-byte blocks. This observation does not identify an algorithm or prove
semantic differences: fresh nonces or session state can change ciphertext even
when the underlying readings are unchanged. More captures alone do not provide
an established way to recover the plaintext or the keys.

## Official setup utility: static inspection

The official Linux setup utility distributed by Netatmo was unpacked and
inspected as an x86-64 binary, without running it against the station. Its Qt
metadata contains names including `getDeviceIDs()`, `getNetwConfig()`,
`rfGetModules()`, `fwUpdate(...)`, and `factoryReset()`, as well as a
`/dev/hidraw%d` path. These strings are evidence of possible utility features,
not proof of which USB commands a v4 station accepts or whether any expose
measurements, firmware or keys. In particular, a network configuration response
could contain Wi-Fi credentials: do not log or publish raw USB replies.

The utility also includes update and reset operations, so it must not be used
blindly for probing. A future inspection should begin with USB descriptor and
interface enumeration, preserve the current configuration, and avoid sending
state-changing commands. Netatmo's support page documents the setup utility:
https://helpcenter.netatmo.com/hc/en-us/articles/33570007139346-Installing-the-Weather-Station-and-its-modules-from-a-computer

## Passive USB observation (v4, firmware 300)

The main station enumerated as USB HID vendor `25da`, product `0001`, device
revision `4.00`. Its HID descriptor specifies report ID 1 and 57-byte input
and output payloads. Passive input reports read via hidraw are 58 bytes
including the report ID. During a 20-second observation, 16 reports arrived
without any output commands being sent by the analysis process.

All 16 reports had the prefix `01 00 55 04 00 38`, followed by three varying bytes and 49
zero bytes. Follow-up observations across a low-byte rollover indicate that
the first two varying bytes, read big-endian, increment per report; the sum
of those two bytes plus the third is constant modulo 256. This resembles a
counter and checksum, but their semantics are unknown. These reports do not by themselves reveal weather measurements.
USB report captures are private and are excluded from this repository.

After reconnecting the same station, a second passive observation covered
360 seconds on an already enumerated USB connection. It recorded 287 input
reports of 58 bytes each. Every report matched the `0038` control pattern,
passed the inner checksum check and carried the next consecutive counter
value. The window exceeds the roughly five-minute spacing seen between Wi-Fi
bursts, but the USB run had no simultaneous network capture. No other USB
message type or unsolicited measurement appeared during this window. This test
did not exercise USB requests or capture USB traffic during device startup.


### Candidate HID fragment flags

Static decompilation of the official Linux wizard's HID receive worker shows
it resets its buffer when bit 0 of a fragment flag is clear, appends the
fragment data, and emits the buffer when bit 1 is clear. This supports an
interpretation of bit 0 as continuation and bit 1 as more fragments. The
observed v4 reports have report ID 1 followed by flag `00`, so each observed
report corresponds to one complete padded message under that interpretation.
The embedded message's actual length and command meanings remain unknown.
The included parser implements these candidate fragment rules and rejects
incomplete sequences; multi-fragment behavior is tested with synthetic reports,
not yet validated against a real station. No output commands have been sent.

### Inner message framing from the official receiver

Static decompilation of the official Linux wizard's receiver (`0x413100` in
the examined binary) shows a `55` marker followed by a length. A nonzero
length byte gives the payload size directly; `00` introduces an extended
16-bit big-endian length. The checksum byte makes the sum of the encoded
length bytes, payload, and checksum zero modulo 256. The receiver calls its
handler only for messages longer than one byte with a valid checksum.

This corrects the earlier hypothesis that all lengths were little-endian
16-bit: the zero byte after `04` belongs to the payload, not the length. The
16 captured messages all have a four-byte payload beginning `00 38`, followed
by a big-endian counter, and a valid checksum. Their exact purpose remains
unknown. This code analysis has not established which command obtains sensor
readings; do not send guessed commands. The parser is tested on observed
messages and synthetic extended-length and invalid-checksum examples.

### Identifier 0038: connection-management evidence

Static decompilation of the wizard identifies two paths involving message
payload identifier `00 38`. Function `0x414b90` constructs a four-byte
payload consisting of `00 38` followed by a changing two-byte sequence,
sends it, and waits for a matching `38` message. Function `0x415700` can
also wait for a `38` message during initialization. These are control-flow
observations from a stripped binary, not recovered original symbol names.

The observed unsolicited USB reports have the same four-byte layout. This
strongly supports a connection-management or liveness role for those reports;
it does not establish that they contain sensor values. No active USB request
has been transmitted to the physical station by this project.

### Static trace of `getDeviceIDs()`

Qt metadata from the examined Linux wizard maps `getDeviceIDs()` to an internal
thread operation. Its dispatcher selects a request builder that prepares the
six bytes `20 00 02 00 00 01` and passes them to a file descriptor. This is
observed in the utility's in-process protocol before all routing/transport
layers have been traced. It is not established that these bytes are a valid
HID report or a safe, read-only request on the device. Do not send them to the
station based on this finding. The utility expects a response marker `0x21` in
its internal decoder and copies a length-delimited result, whose fields and
security sensitivity are not yet established. No physical request has been
sent, and no sensor-reading command has been identified.

Follow-up static analysis confirms that the six-byte identification request is
written to a descriptor initialized by `pipe()`, rather than directly to
`hidraw`. A second pipe and a separate HID bridge are also initialized in the
same utility. This confirms that the previously identified bytes belong to an
intermediate inter-thread interface; their final translation to station-facing
messages and any association with live measurements remain unproven.

### Intermediate transport envelope

Static analysis of the wizard identifies a sender at `0x416320`. It places
`00 42` or `00 43` in the first two payload bytes depending on connection
state, followed by two-byte big-endian sequence and channel-like identifiers;
the caller reads data into the buffer beginning six bytes after the start.
The sender sets the payload length to the data length plus six before calling
the `55` frame writer. The receive dispatcher also treats `42`/`43` as data
messages and passes bytes after the six-byte prefix to a registered callback.

This supports a layered transport model, but does not prove that the earlier
identification request uses this path on every station, establish channel
negotiation, or establish which data represent sensor measurements. The station
was not connected or queried during this static investigation.

### Scope of the setup utility's named operations

The utility's `DeviceManager` Qt metadata lists 101 signals and slots. A
bounded string search of this binary did not find explicitly named methods for
reading temperature, humidity, pressure, CO2, noise or measurements. The list
includes device identifiers, network configuration and radio-module management.
This negative result is not proof that the hardware cannot return sensor data:
measurements may use generic commands, different names, or firmware-only
features. It does limit what can be inferred from this setup utility alone.

The repository now includes a candidate parser for the six-byte data envelope.
Its tests use synthetic messages only: no captured physical USB `42`/`43`
message is available to validate field semantics or sensor-data extraction.

### Firmware lookup in the setup utility

The [official release notes](https://helpcenter.netatmo.com/hc/en-us/articles/11723950562962-Weather-Station-firmware-and-its-modules)
list main-module firmware v300 in August 2025 and describe automatic rollout.
The release page has no image download.

The local Linux wizard is an x86-64 ELF for the host computer. In the unpacked
binary (SHA-256 `f29e0b3e861917a1fccfd163ac34f7eb09cfd26fa7bba08dee2b3bf985e9b71d`),
the routine at `0x436860` builds an argument map with `access_token`, `fw` and
`hw_version` keys. It then dispatches the `getfirmwareinfo` operation with a Qt
network-reply handler. This identifies a token-bearing firmware lookup in the
wizard. It does not establish current server behavior or identify an image
for v4/v300. No live lookup was attempted. The official support pages and
public repository results checked for this investigation did not yield a
matching image. [netatmo-dl](https://github.com/openfirmware/netatmo-dl) exports
weather data from the cloud.

### Channel lifecycle and retransmission (static evidence)

In the same examined wizard, a routine at `0x415c10` constructs a seven-byte
control payload beginning `00 3f`, assigns a channel-like value of 1, then
waits for a matching `3f` response. Another routine at `0x415cb0` constructs a
six-byte `00 40` payload with the same channel-like value and waits for `40`.
Their placement and state changes suggest channel opening and closing, but the
exact peer behavior has not been observed. A retry routine (`0x416280`)
re-sends the stored outgoing frame after roughly 500 ms while awaiting a
response, with a bounded retry count. These conclusions are based on static
code and have not been tested against a station; neither routine identifies a
weather-reading operation. No packet-transmission support is implemented here.


### Internal request header

The static request builder and response header reader in the official x86-64
Linux wizard support a four-byte internal header: a two-byte little-endian
type followed by a two-byte little-endian body length. For example, the
identification-related request previously traced (`20 00 02 00 00 01`) is
type `0x20`, length 2, body `00 01`; its response handler tests type `0x21`.
These bytes were observed in the utility's local pipe, not on the station.
The repository includes a bounded parser for this header, validated with
synthetic examples. The semantics of type 0x20 body parameters and response
contents are not established, and no sensor-reading request is identified.

### Sequence shared by startup and periodic exchanges

The two periodic exchanges on the established connection start with a
station-to-server message. Within a one-second grouping threshold, each has
the same order of directions and TCP payload lengths. The same opening and
closing sequence also occurs twice in the reboot capture, after the initial
server-initiated handshake. The opening is S26 R24 R24 S24 R26 S36 R24 and the
closing is S84 R24 S24 (S = station, R = server, number = bytes of TCP payload).
The middle differs across exchanges:

| Observation | Middle sequence |
| --- | --- |
| First exchange after startup handshake | 16 × S900 R24, then S864 R24 |
| Second exchange after startup handshake | S24 R24 |
| Each of two recurring exchanges | S97 R24 |

This identifies a candidate position to compare against timestamped reference
measurements. Length and position alone do not establish that the middle
contains measurements. The recurring exchanges are station-initiated even
though the server sent the first application message during session startup.

After removing the four-byte application header, the recurring middle record
has a 93-byte body and type `0002`. The two observed 93-byte bodies match at
one byte offset. Across the reboot and longer captures, all 42 server-to-station
`0002` bodies of 20 bytes are distinct, with no byte offset constant across
them. The 16 same-size station bodies of 896 bytes during the startup transfer
also have no constant byte offset. These observations refer to records aligned
by their length and direction. They do not prove a specific cipher or establish
which part, if any, is plaintext. The observed `0002` body sizes occupy eight
different residues modulo 16. A fixed-size envelope around whole 16-byte cipher
blocks cannot by itself account for all those sizes.

The two recurring records are 302.757 seconds apart on the capture clock.
A byte-offset scan of 49 station-to-server `0002`
bodies included these two records. It checked the capture date as ASCII and
32-bit Unix seconds plus 64-bit Unix seconds, milliseconds and microseconds
in both byte orders. A binary time had to fall within 24 hours before the
packet or one minute after it. Neither periodic body matched. There was one
unpaired 32-bit match in the 896-byte startup bodies, with no corresponding
match at that offset in the other fifteen bodies of that size. The scan also
found no complete gzip or zlib stream beginning at byte zero of any body.
Other time encodings, different compression framing and encrypted fields
remain possible. The recorded times refer to transmission, and the actual
sample timestamps are still unknown.

### Independent network trace

The [public packet listing](https://gist.github.com/npenin/39b5d6d22c1e6f7002569b56af20280e)
does not identify the device or firmware. Its annotated layout begins at the
IPv4 header. `45 00` includes the IPv4 version and header length, and the
annotated `50 10` and `50 18` fields are TCP's header length and flags. These
fields are outside the application body, so their readability provides no
evidence about application-layer encryption.

Among the 467 listed IPv4/TCP packets whose displayed byte count matches the
IP total length, 101 carry TCP payload on port 25050. Using each packet's
own IP and TCP header lengths, each of those payloads matches one record
with a four-byte header and a little-endian body length. This includes
39 server-to-device `0002` records with 20-byte bodies and six
device-to-server `0302` records with 996-byte bodies. This supports a shared
record layout. Neither the annotations nor the observed lengths identify
weather measurements or establish the meaning of `0002` or `0302`. The
complete packets have no TCP SYN or `0102` and `0202` handshake records to
compare with the startup exchange seen on hardware v4 / firmware 300.
