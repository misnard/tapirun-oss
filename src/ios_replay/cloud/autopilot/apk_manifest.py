"""Read only the root package attribute of a bounded, compiled Android XML manifest."""

import struct


def string(pool, index):
    # ResStringPool stores offsets relative to stringsStart. Decode only referenced strings.
    _, header, _, count, styles, flags, start, end = struct.unpack_from("<HH6I", pool)
    if (
        header < 28
        or index >= count
        or start < header + 4 * (count + styles)
        or not start < (end or len(pool)) <= len(pool)
    ):
        raise ValueError
    pos = start + struct.unpack_from("<I", pool, header + 4 * index)[0]
    pool = pool[: end or len(pool)]
    if flags & 0x100:
        # UTF-8 stores both the UTF-16 unit count and the byte count.
        pos += 2 if pool[pos] & 0x80 else 1
        size = pool[pos]
        pos += 1
        if size & 0x80:
            size = ((size & 127) << 8) | pool[pos]
            pos += 1
        if size > 1024 or pool[pos + size] != 0:
            raise ValueError
        return bytes(pool[pos : pos + size]).decode("utf-8")
    units = struct.unpack_from("<H", pool, pos)[0]
    pos += 2
    if units > 1024 or struct.unpack_from("<H", pool, pos + units * 2)[0] != 0:
        raise ValueError
    return bytes(pool[pos : pos + units * 2]).decode("utf-16-le")


def package(data):
    """The worker separately checks the actual package with aapt2 and its install receipt."""
    if data[:8] != struct.pack("<HHI", 3, 8, len(data)):
        raise ValueError
    data = memoryview(data)
    pool = None
    pos = 8
    for _ in range(256):
        kind, header, size = struct.unpack_from("<HHI", data, pos)
        if not 8 <= header <= size <= len(data) - pos:
            raise ValueError
        chunk = data[pos : pos + size]
        pos += size
        if kind == 1 and pool is None:
            pool = chunk
        elif kind == 0x0102 and pool is not None:
            ns, name, start, stride, count = struct.unpack_from("<II3H", chunk, header)
            if (
                header < 16
                or start < 20
                or stride < 20
                or count > 256
                or header + start + count * stride > size
                or ns != 0xFFFFFFFF
                or string(pool, name) != "manifest"
            ):
                raise ValueError
            found = []
            for n in range(count):
                namespace, name, raw, width, _, value_type, value = struct.unpack_from(
                    "<IIIHBBI", chunk, header + start + n * stride
                )
                if namespace == 0xFFFFFFFF and string(pool, name) == "package":
                    if width != 8 or value_type != 3 or raw not in (0xFFFFFFFF, value):
                        raise ValueError
                    found.append(string(pool, value))
            if len(found) == 1 and 0 < len(found[0]) <= 255:
                return found[0]
            raise ValueError
        elif kind not in (0x0180, 0x0100):  # Resource IDs and namespace declarations.
            raise ValueError
    raise ValueError
