#!/usr/bin/env python3
"""Inspect captured Netatmo TCP record boundaries; does not decrypt payloads."""
import argparse
import collections
import json
import subprocess
import sys

PORT = 25050
MAX_STREAM = 32 * 1024 * 1024


class CaptureError(Exception):
    pass


def reassemble(segments):
    """Reassemble one TCP direction; reject gaps and conflicting retransmissions.

    TCP sequence numbers are 32-bit and interpreted relative to the first
    observed payload. A capture beginning mid-stream cannot prove alignment.
    """
    if not segments:
        return b""
    base = segments[0][0]
    ordered = sorted(((seq - base) % (1 << 32), data) for seq, data in segments)
    result = bytearray()
    for offset, data in ordered:
        if offset >= (1 << 31) or offset + len(data) > MAX_STREAM:
            raise CaptureError("sequence range is too large or ambiguous")
        if offset > len(result):
            raise CaptureError("TCP stream has a gap of %d bytes" % (offset - len(result)))
        overlap = min(len(data), len(result) - offset)
        if result[offset:offset + overlap] != data[:overlap]:
            raise CaptureError("conflicting TCP retransmission")
        result.extend(data[overlap:])
    return bytes(result)


def records(data):
    """Parse the observed 2-byte type + little-endian 2-byte length framing."""
    result = []
    pos = 0
    while pos < len(data):
        if len(data) - pos < 4:
            raise CaptureError("incomplete record header at offset %d" % pos)
        kind = data[pos:pos + 2].hex()
        size = int.from_bytes(data[pos + 2:pos + 4], "little")
        if len(data) - pos - 4 < size:
            raise CaptureError("incomplete record body at offset %d" % pos)
        result.append((kind, size))
        pos += 4 + size
    return result


def read_capture(path, stream):
    command = ["tshark", "-r", path, "-Y", "tcp.stream == %d && tcp.len > 0" % stream,
               "-T", "fields", "-e", "tcp.srcport", "-e", "tcp.dstport",
               "-e", "tcp.seq_raw", "-e", "tcp.payload"]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, check=True)
    except FileNotFoundError as exc:
        raise CaptureError("tshark is required (install Wireshark)") from exc
    except subprocess.CalledProcessError as exc:
        raise CaptureError("tshark failed: " + exc.stderr.strip()) from exc
    directions = collections.defaultdict(list)
    for row in proc.stdout.splitlines():
        fields = row.split("\t")
        if len(fields) != 4:
            raise CaptureError("unexpected tshark output")
        source, dest, seq, payload = fields
        if source != str(PORT) and dest != str(PORT):
            raise CaptureError("selected stream does not use TCP port %d" % PORT)
        direction = "server_to_station" if source == str(PORT) else "station_to_server"
        try:
            directions[direction].append((int(seq), bytes.fromhex(payload)))
        except ValueError as exc:
            raise CaptureError("invalid TCP sequence or payload") from exc
    if not directions:
        raise CaptureError("selected stream has no TCP payload")
    return directions


def summarize(directions):
    result = {}
    for direction, segments in directions.items():
        data = reassemble(segments)
        found = records(data)
        counts = collections.Counter(kind for kind, _ in found)
        result[direction] = {"tcp_bytes": len(data), "records": len(found),
                             "record_types": dict(sorted(counts.items())),
                             "payload_lengths": [size for _, size in found]}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="pcap or pcapng file")
    parser.add_argument("--stream", type=int, required=True, help="TCP stream number from Wireshark")
    args = parser.parse_args(argv)
    if args.stream < 0:
        parser.error("--stream must be non-negative")
    try:
        result = summarize(read_capture(args.capture, args.stream))
    except CaptureError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    print(json.dumps({"stream": args.stream,
                      "warning": "Record boundaries are inferred; no payload is decrypted. A midstream capture may be misaligned.",
                      "directions": result}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
