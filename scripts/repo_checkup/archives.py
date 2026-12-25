from __future__ import annotations

import io
import posixpath
import tarfile
import zipfile
import zlib

from .model import Unusable

LARGEST = 100_000_000
MOST_FILES = 50_000
LARGEST_HEADER, MOST_FIELDS = 8192, 20

TOO_LARGE = "it holds more than this check reads"
ODD = "a file of it is built in an unusual way, so parts of it could be missed"


class Entry(tarfile.TarInfo):
    @classmethod
    def fromtarfile(cls, archive):
        head = archive.fileobj.read(tarfile.BLOCKSIZE)
        archive.fileobj.seek(-len(head), io.SEEK_CUR)
        try:
            # Never let tarfile read these first: it copies what they hold into every file that follows, and that can fill the memory.
            if head[156:157] in (b"x", b"g", b"X", b"L", b"K") and tarfile.nti(head[124:136]) > LARGEST_HEADER:
                raise Unusable(ODD)
            item = super().fromtarfile(archive)
        except tarfile.InvalidHeaderError:
            # Never leave this to tarfile: it takes a broken header for the end, and says nothing about the files behind it.
            raise Unusable(ODD) from None
        if len(item.pax_headers) > MOST_FIELDS:
            raise Unusable(ODD)
        return item


def unpack(data, kind):
    try:
        files = _untar(data) if kind == "tar" else _unzip(data)
    except (Unusable, MemoryError, OSError):
        raise
    except Exception:
        # Never name the errors here: tarfile, zipfile and zlib have many, and not all of them are their own.
        raise Unusable(ODD) from None
    # Never leave this out: a file is reported with every folder above it, which takes the square of the depth.
    if sum(len(name) * name.count("/") for name, _ in files) > LARGEST:
        raise Unusable(ODD)
    return [(posixpath.normpath(name).lstrip("/"), body) for name, body in files]


def _untar(data):
    # Never let tarfile open the compressed file itself: it reads on without a limit, and is content with a file that is cut off.
    reader = zlib.decompressobj(31)
    content = reader.decompress(data, LARGEST)
    if reader.unconsumed_tail:
        raise Unusable(TOO_LARGE)
    if not reader.eof or reader.unused_data.strip(b"\0"):
        raise Unusable(ODD)
    files = []
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:", tarinfo=Entry) as archive:
        for item in archive:
            # Never take a second size for a file: tarfile then reads as much as that one says, and goes on after what the first one says.
            if "size" in item.pax_headers or item.issparse() or not (item.isreg() or item.isdir() or item.issym()):
                raise Unusable(ODD)
            if len(files) == MOST_FILES:
                raise Unusable(TOO_LARGE)
            if not item.isdir():
                files.append((item.name, item.linkname.encode("utf-8", "surrogateescape") if item.issym() else archive.extractfile(item).read()))
        # Never trust the end that tarfile sees: more files can follow it.
        if content[archive.offset :].strip(b"\0"):
            raise Unusable(ODD)
    return files


def _unzip(data):
    files, left = [], LARGEST
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        items = [item for item in archive.infolist() if not item.is_dir()]
        if len(items) > MOST_FILES or sum(item.file_size for item in items) > LARGEST:
            raise Unusable(TOO_LARGE)
        for item in items:
            if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) or item.flag_bits & 1:
                raise Unusable(ODD)
            with archive.open(item) as file:
                # Never read without a number: the size that a zip file gives for its content can be a lie.
                body = file.read(item.file_size + 1)
            left -= len(body)
            if len(body) != item.file_size or left < 0:
                raise Unusable(ODD)
            files.append((item.filename, body))
    return files
