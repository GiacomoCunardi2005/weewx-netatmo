#!/usr/bin/env python3
"""Passively observe Netatmo hidraw input; never send USB commands."""
import argparse
import collections
import json
import os
import select
import sys
import time

REPORT_SIZE = 58
HEARTBEAT_PREFIX = bytes.fromhex('01 00 55 04 00 38')



def reassemble_hid(reports):
    """Reassemble candidate HID fragments based on the official utility's reader.

    Return padded messages. The embedded protocol length/padding is unknown.
    Reject an initial continuation, unexpected restart, and a final incomplete
    message instead of silently constructing a false message.
    """
    messages = []
    pending = None
    for report in reports:
        if len(report) != REPORT_SIZE or report[0] != 1:
            raise ValueError('unsupported HID report')
        flags = report[1]
        if flags & ~3:
            raise ValueError('unknown HID fragment flags')
        if flags & 1:
            if pending is None:
                raise ValueError('capture begins with a continuation')
        else:
            if pending is not None:
                raise ValueError('message restarted before final fragment')
            pending = bytearray()
        pending.extend(report[2:])
        if not flags & 2:
            messages.append(bytes(pending))
            pending = None
    if pending is not None:
        raise ValueError('capture ends with an incomplete message')
    return messages



def parse_usb_message(message):
    """Parse the message format observed in the official utility's receiver.

    Length is one byte for 1..255; a zero introduces a two-byte big-endian
    length. The checksum is the negative sum of encoded length and payload.
    Bytes after the checksum are transport padding. Payload remains opaque.
    """
    if len(message) < 3 or message[0] != 0x55:
        raise ValueError('unsupported message marker')
    if message[1]:
        length, start = message[1], 2
    else:
        if len(message) < 5:
            raise ValueError('truncated USB length')
        length, start = int.from_bytes(message[2:4], 'big'), 4
    end = start + length
    if end >= len(message):
        raise ValueError('truncated USB message')
    if sum(message[1:end + 1]) % 256:
        raise ValueError('USB checksum mismatch')
    return message[start:end]



def parse_transport_message(payload):
    """Interpret the candidate data envelope; do not infer sensor values.

    Offsets are inferred from the Linux wizard's sender/receiver; no physical
    0x42/0x43 USB samples have been obtained to verify this interpretation.
    """
    if len(payload) < 6 or payload[0] != 0 or payload[1] not in (0x42, 0x43):
        raise ValueError('unsupported or truncated transport message')
    return {
        'kind': payload[1],
        'sequence': int.from_bytes(payload[2:4], 'big'),
        'channel': int.from_bytes(payload[4:6], 'big'),
        'body': payload[6:],
    }



def parse_internal_record(data):
    """Interpret the wizard's internal 16-bit type/length envelope.

    This is based on static program analysis, not a sensor-reading protocol.
    Return a type, opaque body and consumed byte count for stream parsing.
    """
    if len(data) < 4:
        raise ValueError('truncated internal header')
    kind = int.from_bytes(data[:2], 'little')
    size = int.from_bytes(data[2:4], 'little')
    end = 4 + size
    if len(data) < end:
        raise ValueError('truncated internal body')
    return kind, data[4:end], end


def summarize(reports):
    frame_types = collections.Counter()
    framing_errors = collections.Counter()
    try:
        messages = reassemble_hid(reports)
    except ValueError as exc:
        messages = []
        framing_errors[str(exc)] += 1
    for message in messages:
        try:
            payload = parse_usb_message(message)
        except ValueError as exc:
            framing_errors[str(exc)] += 1
        else:
            if len(payload) < 2:
                framing_errors['USB message lacks a type'] += 1
            else:
                frame_types[payload[:2].hex()] += 1

    pulse = [r for r in reports if len(r) == REPORT_SIZE and r.startswith(HEARTBEAT_PREFIX)
             and not any(r[9:])]
    seq = [int.from_bytes(r[6:8], 'big') for r in pulse]
    return {
        'reports': len(reports),
        'report_sizes': dict(collections.Counter(map(len, reports))),
        'known_pattern_reports': len(pulse),
        'validated_frame_types': dict(frame_types),
        'framing_errors': dict(framing_errors),
        'counter_is_consecutive': len(seq) > 1 and all((x + 1) % 65536 == y for x, y in zip(seq, seq[1:])),
        'counter_check_sum_is_constant': len(pulse) > 1 and len({(r[6] + r[7] + r[8]) % 256 for r in pulse}) == 1,
        'warning': 'This pattern is not decoded weather data; other report contents are not printed.',
    }


def observe(path, seconds):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        until = time.monotonic() + seconds
        reports = []
        while time.monotonic() < until:
            ready, _, _ = select.select([fd], [], [], max(0, until - time.monotonic()))
            if not ready:
                break
            try:
                data = os.read(fd, 4096)
            except BlockingIOError:
                continue
            if not data:
                raise OSError('HID device disconnected')
            reports.append(data)
        return reports
    finally:
        os.close(fd)


def read_capture(path):
    """Read a local file containing consecutive 58-byte HID input reports."""
    with open(path, 'rb') as capture:
        reports = list(iter(lambda: capture.read(REPORT_SIZE), b''))
    if reports and len(reports[-1]) != REPORT_SIZE:
        raise ValueError('capture ends with a partial HID report')
    return reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('device', nargs='?', help='Path to the station HID device, e.g. /dev/hidraw1')
    source.add_argument('--capture', help='Local file of consecutive 58-byte HID reports')
    parser.add_argument('--seconds', type=float, help='Live observation duration (default: 5)')
    args = parser.parse_args()
    if args.seconds is not None and (args.capture or not 0 < args.seconds <= 60):
        parser.error('--seconds applies to live observation and must be in (0, 60]')
    try:
        reports = read_capture(args.capture) if args.capture else observe(args.device, args.seconds or 5)
    except (OSError, ValueError) as exc:
        print('USB observation failed: %s' % exc, file=sys.stderr)
        return 2
    print(json.dumps(summarize(reports), indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
