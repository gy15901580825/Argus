"""Unpack a zip file given as the skill source. The archive is hostile input.

An archive is unpacked only when every tool would unpack it the same way. Anything else is refused with a reason:
the scan must read what a user who unpacks the archive would get. Nothing from the archive is run."""
from __future__ import annotations

import io
import os
import re
import shutil
import stat
import struct
import unicodedata
import zipfile
import zlib
from pathlib import Path

__all__ = ["ArchiveError", "unpack_zip"]

MEMBER_MAX_BYTES = 10 * 1024 * 1024  # The same as the largest file a git source may hold.
PATH_MAX_BYTES = 1024
PART_MAX_BYTES = 255
PATH_MAX_DEPTH = 32
_CHUNK = 64 * 1024
_END = struct.Struct("<4s4H2LH")              # End of central directory record.
_CENTRAL = struct.Struct("<4s6H3L5H2L")       # Central directory entry.
_LOCAL = struct.Struct("<4s5H3L2H")           # Local file header.
_DESCRIPTOR = struct.Struct("<3L")            # CRC, compressed size, size. An optional signature goes first.
_END_SIG, _CENTRAL_SIG, _LOCAL_SIG, _DESCRIPTOR_SIG = b"PK\x05\x06", b"PK\x01\x02", b"PK\x03\x04", b"PK\x07\x08"
_ZIP64_LOCATOR_SIG = b"PK\x06\x07"
_END_SEARCH = _END.size + 0xFFFF
# Deflate options, data descriptor and UTF-8 name. Any other flag is encryption or a feature tools disagree on.
_FLAGS_ALLOWED = 0x0002 | 0x0004 | 0x0008 | 0x0800
_ENCRYPTED = 0x0001 | 0x0040 | 0x2000
_DESCRIPTOR_FLAG, _UTF8_FLAG = 0x0008, 0x0800
_ZIP64_EXTRA, _UNICODE_PATH_EXTRA = 0x0001, 0x7075
# Control characters, and the characters Windows does not allow in a name (a backslash, a drive or stream colon).
_UNSAFE_NAME = re.compile(r'[\x00-\x1f\x7f-\x9f\\:*?"<>|]')
_RESERVED = re.compile(r"(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\..*)?", re.I)


class ArchiveError(ValueError):
    """The archive is refused. The message says why and holds no raw bytes from the archive."""


def _shown(name: str) -> str:
    return repr(name[:80])


class _Member:
    __slots__ = ("name", "parts", "is_dir", "special", "flags", "method", "crc", "packed", "size", "offset",
                 "raw_name", "data")


def _extras(extra: bytes, name: str) -> None:
    """Refuse the extra fields that give a member a second size or a second name."""
    position = 0
    while len(extra) - position >= 4:
        kind, length = struct.unpack_from("<2H", extra, position)
        body = extra[position + 4:position + 4 + length]
        if len(body) != length:
            raise ArchiveError(f"member {_shown(name)} has a corrupt extra field.")
        if kind == _ZIP64_EXTRA:
            raise ArchiveError("it uses zip64, which an archive within the size limits does not need.")
        if kind == _UNICODE_PATH_EXTRA and body[5:] != name.encode("utf-8"):
            raise ArchiveError(f"member {_shown(name)} carries a second, different name, and unzip tools "
                               "disagree on which one to use.")
        position += 4 + length


def _name(raw: bytes) -> str:
    try:
        # With or without the UTF-8 flag: current unzip tools read a name with non-ASCII bytes as UTF-8.
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ArchiveError("a member name is not valid UTF-8, and unzip tools disagree on how to read it.") from None


def _parts(name: str) -> tuple[str, ...]:
    """The folder parts of a member name, or an error when the name could land outside the output folder or
    would not be the same file on every system."""
    if _UNSAFE_NAME.search(name):
        raise ArchiveError(f"member name {_shown(name)} holds a control character, a backslash or one of "
                           ': * ? " < > |.')
    if name.startswith("/"):
        raise ArchiveError(f"member name {_shown(name)} is an absolute path.")
    parts = tuple((name[:-1] if name.endswith("/") else name).split("/"))
    for part in parts:
        if part in ("", ".", ".."):
            raise ArchiveError(f"member name {_shown(name)} has an empty, '.' or '..' part.")
        if part != part.rstrip(". ") or _RESERVED.fullmatch(part):
            raise ArchiveError(f"member name {_shown(name)} is not a valid file name on every system.")
        if len(part.encode("utf-8")) > PART_MAX_BYTES:
            raise ArchiveError(f"member name {_shown(name)} has a part longer than {PART_MAX_BYTES} bytes.")
    if len(name.encode("utf-8")) > PATH_MAX_BYTES or len(parts) > PATH_MAX_DEPTH:
        raise ArchiveError(f"member name {_shown(name)} is longer than {PATH_MAX_BYTES} bytes or deeper than "
                           f"{PATH_MAX_DEPTH} folders.")
    return parts


def _directory(data: bytes, max_members: int, max_bytes: int) -> list[_Member]:
    """Read the end record and the central directory, and check them against every local header.

    The file must be exactly: members from byte 0 with no gap or overlap, the central directory, one end
    record, the comment. One pass over the headers, so the cost is linear in the member count."""
    end = data.rfind(_END_SIG, max(0, len(data) - _END_SEARCH))
    if end < 0:
        raise ArchiveError("it is not a zip archive, or it is cut short.")
    # An end record is a signature whose comment runs exactly to the end of the file. Tools pick different
    # ones when there are two, so there must be one, and it must be the last signature.
    records, position = [], end
    while position >= 0:
        if len(data) - position >= _END.size and \
                position + _END.size + struct.unpack_from("<H", data, position + 20)[0] == len(data):
            records.append(position)
        position = data.rfind(_END_SIG, max(0, len(data) - _END_SEARCH), position)
    if len(records) > 1:
        raise ArchiveError("it has more than one end record.")
    if records != [end]:
        raise ArchiveError("its end record is cut short, or it has data after the end record that is not the "
                           "archive comment.")
    _, disk, start_disk, disk_count, count, directory_size, directory_start, _ = _END.unpack_from(data, end)
    if 0xFFFF in (disk, start_disk, count, disk_count) or 0xFFFFFFFF in (directory_size, directory_start) \
            or data[max(0, end - 20):end][:4] == _ZIP64_LOCATOR_SIG:
        raise ArchiveError("it uses zip64, which an archive within the size limits does not need.")
    if disk or start_disk or disk_count != count:
        raise ArchiveError("it is one part of a multi-part archive.")
    if count > max_members:
        raise ArchiveError(f"it holds more than {max_members} members.")
    if directory_start + directory_size != end:
        raise ArchiveError("its central directory does not end at the end record.")

    members, position, total = [], directory_start, 0
    while position < end:
        if len(members) >= count:
            raise ArchiveError("its central directory holds more members than the end record counts.")
        if end - position < _CENTRAL.size:
            raise ArchiveError("its central directory is cut short.")
        (signature, _, _, flags, method, _, _, crc, packed, size, name_size, extra_size, comment_size, first_disk, _,
         external, offset) = _CENTRAL.unpack_from(data, position)
        if signature != _CENTRAL_SIG:
            raise ArchiveError("its central directory is corrupt.")
        position += _CENTRAL.size
        if end - position < name_size + extra_size + comment_size:
            raise ArchiveError("its central directory is cut short.")
        member = _Member()
        member.raw_name = data[position:position + name_size]
        member.name = name = _name(member.raw_name)
        if flags & _ENCRYPTED:
            raise ArchiveError(f"member {_shown(name)} is encrypted. Password-protected archives are not supported.")
        if flags & ~_FLAGS_ALLOWED:
            raise ArchiveError(f"member {_shown(name)} uses a zip feature that is not supported.")
        if method not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ArchiveError(f"member {_shown(name)} uses a compression method that is not supported. "
                               "Only stored and deflated members are read.")
        if 0xFFFFFFFF in (packed, size, offset) or first_disk == 0xFFFF:
            raise ArchiveError("it uses zip64, which an archive within the size limits does not need.")
        if first_disk:
            raise ArchiveError("it is one part of a multi-part archive.")
        _extras(data[position + name_size:position + name_size + extra_size], name)
        position += name_size + extra_size + comment_size
        member.parts = _parts(name)
        member.is_dir = name.endswith("/")
        kind = stat.S_IFMT(external >> 16)
        if (member.is_dir and (packed or size or kind not in (0, stat.S_IFDIR))) or (
                not member.is_dir and kind == stat.S_IFDIR) or (method == zipfile.ZIP_STORED and packed != size):
            raise ArchiveError(f"member {_shown(name)} is described in two ways that disagree.")
        # A link, device, fifo or socket is never created. It is recorded and reported.
        member.special = "" if kind in (0, stat.S_IFREG, stat.S_IFDIR) else \
            "link" if kind == stat.S_IFLNK else "special"
        total += size
        if size > MEMBER_MAX_BYTES:
            raise ArchiveError(f"member {_shown(name)} is larger than {MEMBER_MAX_BYTES // (1024 * 1024)} MiB.")
        if total > max_bytes:
            raise ArchiveError(f"it unpacks to more than {max_bytes // (1024 * 1024)} MiB.")
        member.flags, member.method, member.crc = flags, method, crc
        member.packed, member.size, member.offset = packed, size, offset
        members.append(member)
    if len(members) != count:
        raise ArchiveError("its central directory holds fewer members than the end record counts.")

    position = 0
    for member in sorted(members, key=lambda m: m.offset):
        name = member.name
        if member.offset != position:
            raise ArchiveError("it has data before its first member." if position == 0 else
                               f"it has a gap, an overlap or a hidden member before {_shown(name)}.")
        if directory_start - position < _LOCAL.size:
            raise ArchiveError(f"the header of member {_shown(name)} is cut short.")
        signature, _, flags, method, _, _, crc, packed, size, name_size, extra_size = _LOCAL.unpack_from(data, position)
        if signature != _LOCAL_SIG:
            raise ArchiveError("it has data before its first member." if position == 0 else
                               f"the header of member {_shown(name)} is corrupt.")
        position += _LOCAL.size
        _extras(data[position + name_size:position + name_size + extra_size], name)
        described = bool(flags & _DESCRIPTOR_FLAG)
        if (data[position:position + name_size] != member.raw_name or flags != member.flags
                or method != member.method
                or ((crc, packed, size) != (member.crc, member.packed, member.size)
                    and not (described and (crc, packed, size) == (0, 0, 0)))):
            raise ArchiveError(f"the header of member {_shown(name)} disagrees with the central directory.")
        position += name_size + extra_size
        if directory_start - position < member.packed:
            raise ArchiveError(f"member {_shown(name)} is cut short.")
        member.data = position
        position += member.packed
        if described:
            if data[position:position + 4] == _DESCRIPTOR_SIG:
                position += 4
            if directory_start - position < _DESCRIPTOR.size or _DESCRIPTOR.unpack_from(data, position) != (
                    member.crc, member.packed, member.size):
                raise ArchiveError(f"the data descriptor of member {_shown(name)} disagrees with the central "
                                   "directory.")
            position += _DESCRIPTOR.size
    if position != directory_start:
        raise ArchiveError("it has data between its last member and the central directory.")
    return members


def _inflate_check(data: bytes, member: _Member) -> None:
    """The deflate stream must end exactly at the member's last byte and give exactly the size and CRC the
    directory states. Unzip tools disagree on a member that says less than it holds, and zipfile cuts it short.
    The output is counted as it is produced, so a member cannot cost more than its stated size."""
    view = memoryview(data)[member.data:member.data + member.packed]
    inflater = zlib.decompressobj(-zlib.MAX_WBITS)
    position = produced = crc = 0
    pending = b""
    while not inflater.eof:
        if not pending:
            pending = bytes(view[position:position + _CHUNK])
            position += len(pending)
        fed = bool(pending)
        piece = inflater.decompress(pending, _CHUNK)
        produced += len(piece)
        if produced > member.size:
            raise ArchiveError(f"member {_shown(member.name)} unpacks to more than the size its header states.")
        crc = zlib.crc32(piece, crc)
        pending = inflater.unconsumed_tail
        # With no input left the inflater can still hold output that the length limit cut off, so it is
        # asked again until it gives nothing.
        if not fed and not piece:
            break
    if not inflater.eof or inflater.unused_data or position != len(view) or produced != member.size \
            or crc != member.crc:
        raise ArchiveError(f"the data of member {_shown(member.name)} does not match its header.")


def _target(dest: str, parts: tuple[str, ...]) -> str:
    """Make the member's folders and return its path. The folders must really be inside the output folder."""
    parent = dest
    for part in parts[:-1]:
        parent = os.path.join(parent, part)
        try:
            os.mkdir(parent, 0o755)
        except FileExistsError:
            pass
    if os.path.realpath(parent) != parent:
        raise ArchiveError(f"member {_shown('/'.join(parts))} would be written outside the output folder.")
    return os.path.join(parent, parts[-1])


def _read_source(path: Path, max_bytes: int) -> bytes:
    # A link is refused: the user names the file to scan, and a link in a checkout could point the scan at
    # some other file on the machine. O_NOFOLLOW is absent on Windows, so the link is also checked by name.
    if os.path.islink(path):
        raise ArchiveError("it is a symbolic link. Pass the file it points to.")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_BINARY", 0))
    except OSError as e:
        raise ArchiveError(f"it could not be opened ({e.strerror or 'error'}).") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ArchiveError("it is not a regular file.")
        data = stream.read(max_bytes + 1) if info.st_size <= max_bytes else b""
    if info.st_size > max_bytes or len(data) > max_bytes:
        raise ArchiveError(f"the file is larger than {max_bytes // (1024 * 1024)} MiB.")
    return data


def unpack_zip(path: Path, dest: Path, *, max_members: int, max_bytes: int) -> dict[str, str]:
    """Unpack the zip file at `path` into the new folder `dest`. Returns the names of the members that were
    not unpacked, each with its kind: "git" for a file or folder at or under `.git`, which no source is scanned
    with, "link" for a symbolic link, and "special" for a device, fifo or socket.

    Raises ArchiveError, and leaves no `dest`, when the archive passes a limit or is not unambiguous.
    The file itself may be at most `max_bytes`, as may the unpacked total."""
    data = _read_source(Path(path), max_bytes)
    members = _directory(data, max_members, max_bytes)
    dest = os.path.realpath(dest)
    skipped: dict[str, str] = {}
    files: set[str] = set()
    folders: set[str] = set()   # Every folder a member name passes through.
    listed: set[str] = set()    # Folders that have a member of their own.
    spelled: dict[str, str] = {}
    os.mkdir(dest, 0o755)
    try:
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
            infos = archive.infolist()
            if [(i.header_offset, i.compress_size, i.file_size, i.CRC) for i in infos] != [
                    (m.offset, m.packed, m.size, m.crc) for m in members]:
                raise ArchiveError("it is read in two ways that disagree.")
            for member, info in zip(members, infos):
                # Names that differ only in case or in Unicode form are one file on some systems.
                keys = [unicodedata.normalize("NFC", "/".join(member.parts[:n + 1])).casefold()
                        for n in range(len(member.parts))]
                same = all(spelled.setdefault(key, "/".join(member.parts[:n + 1])) == "/".join(member.parts[:n + 1])
                           for n, key in enumerate(keys))
                if not same or keys[-1] in files or (keys[-1] in folders and not member.is_dir) \
                        or files.intersection(keys[:-1]):
                    raise ArchiveError(f"member name {_shown(member.name)} is used twice, also counting names "
                                       "that differ only in case, or is both a file and a folder.")
                folders.update(keys[:-1])
                if member.is_dir:
                    if keys[-1] in listed:
                        raise ArchiveError(f"member name {_shown(member.name)} is used twice.")
                    listed.add(keys[-1])
                    folders.add(keys[-1])
                    if ".git" in member.parts:
                        skipped[member.name] = "git"
                    else:
                        _target(dest, (*member.parts, ""))
                    continue
                files.add(keys[-1])
                if member.method == zipfile.ZIP_DEFLATED:
                    _inflate_check(data, member)
                if member.special or ".git" in member.parts:
                    skipped[member.name] = "git" if ".git" in member.parts else member.special
                    continue
                # A new file only, never executable, and never written through a link.
                fd = os.open(_target(dest, member.parts), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o644)
                written = 0
                with os.fdopen(fd, "wb") as out, archive.open(info) as source:
                    while chunk := source.read(_CHUNK):
                        written += len(chunk)
                        out.write(chunk)
                if written != member.size:
                    raise ArchiveError(f"the data of member {_shown(member.name)} does not match its header.")
        except ArchiveError:
            raise
        except FileExistsError:
            raise ArchiveError("two of its members would be written to the same file.") from None
        except OSError as e:
            raise ArchiveError(f"it could not be unpacked ({e.strerror or 'error'}).") from None
        except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError, struct.error,
                ValueError) as e:
            raise ArchiveError(f"it is not a readable zip archive ({type(e).__name__}).") from None
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return skipped
