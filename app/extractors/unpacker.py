"""Archive unpacker and image metadata / LSB steganography extractor."""

import bz2
import gzip
import lzma
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile
import zipfile
import zlib

from PIL import Image, UnidentifiedImageError

from app.flagfinder.flag_finder import find_flags

_MAX_FILE_BYTES = 5_000_000
_MAX_TOTAL_BYTES = 20_000_000
_MAX_FILES = 50
_MAX_COMPRESSION_RATIO = 100
_MAX_IMAGE_PIXELS = 16_000_000
_COMMON_ZIP_PASSWORDS = (b"", b"password", b"secret", b"ctf", b"123456", b"infected")


def _extract_ascii_runs(data: bytes, min_length: int = 6) -> list[str]:
    runs: list[str] = []
    cur: list[str] = []
    for byte in data:
        if 0x20 <= byte <= 0x7E:
            cur.append(chr(byte))
        else:
            if len(cur) >= min_length:
                runs.append("".join(cur))
            cur = []
    if len(cur) >= min_length:
        runs.append("".join(cur))
    return runs


def extract_image_artifacts(
    image_path: str,
    flag_format: str | None = None,
    max_pixels: int = 32_768,
) -> dict:
    """Extract image metadata chunks and RGB LSB steganography ASCII strings/flags."""
    path = Path(image_path)
    metadata_strings: list[str] = []
    lsb_strings: list[str] = []
    flags: list[str] = []

    try:
        with Image.open(path) as img:
            if img.width * img.height > _MAX_IMAGE_PIXELS:
                raise ValueError(
                    f"Image pixel count ({img.width * img.height}) exceeds limit ({_MAX_IMAGE_PIXELS})."
                )

            for k, v in img.info.items():
                if isinstance(v, (str, bytes)):
                    val = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else v
                    if val.strip():
                        metadata_strings.append(f"{k}: {val}")

            exif = img.getexif()
            if exif:
                for _, val in exif.items():
                    if isinstance(val, (str, bytes)):
                        s = val.decode("utf-8", errors="ignore") if isinstance(val, bytes) else val
                        if s.strip():
                            metadata_strings.append(s.strip())

            rgb = img.convert("RGB")
            raw_pixels = rgb.get_flattened_data() if hasattr(rgb, "get_flattened_data") else rgb.getdata()
            pixels = list(raw_pixels)[:max_pixels]
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError) as exc:
        raise ValueError(f"Unable to process image {image_path}: {exc}") from exc

    bits: list[int] = []
    for r, g, b in pixels:
        bits.append(r & 1)
        bits.append(g & 1)
        bits.append(b & 1)

    byte_out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        val = 0
        for bit_idx in range(8):
            val = (val << 1) | bits[i + bit_idx]
        if val == 0 and len(byte_out) >= 16:
            break
        byte_out.append(val)

    lsb_bytes = bytes(byte_out)
    lsb_strings.extend(_extract_ascii_runs(lsb_bytes, min_length=6))

    for candidate in metadata_strings + lsb_strings:
        for fl in find_flags(candidate, flag_format=flag_format):
            if fl not in flags:
                flags.append(fl)

    return {
        "file": str(path),
        "metadata_strings": metadata_strings,
        "lsb_strings": lsb_strings[:40],
        "flags": flags,
    }


def _stream_decompress(stream, limit: int) -> bytes:
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Decompressed payload exceeds size limit ({limit} bytes).")
    return data


def unpack_archive(
    file_path: str,
    dest_dir: str | None = None,
    max_total_bytes: int = _MAX_TOTAL_BYTES,
) -> dict:
    """
    Safely unpack .zip, .tar*, .gz, .bz2, or .xz archives into a directory
    with path-traversal, symlink, compression-ratio, and cumulative-size guards.
    """
    src = Path(file_path)
    if not src.is_file():
        raise FileNotFoundError(f"Archive not found: {file_path}")

    created_temp_dir = dest_dir is None
    out_dir = Path(dest_dir) if dest_dir else Path(tempfile.mkdtemp(prefix="cryptohunter_unpack_"))
    try:
        return _unpack_archive_inner(src, out_dir, file_path, max_total_bytes)
    except Exception:
        if created_temp_dir:
            shutil.rmtree(out_dir, ignore_errors=True)
        raise


def _unpack_archive_inner(
    src: Path,
    out_dir: Path,
    file_path: str,
    max_total_bytes: int,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_resolved = out_dir.resolve()
    total_limit = max(0, max_total_bytes)
    extracted: list[str] = []
    total_bytes = 0

    if total_limit == 0:
        return {
            "archive_type": None,
            "output_dir": str(out_dir),
            "extracted_files": [],
            "bytes_extracted": 0,
        }

    try:
        if zipfile.is_zipfile(src):
            with zipfile.ZipFile(src, "r") as zf:
                for info in zf.infolist()[:_MAX_FILES]:
                    remaining = total_limit - total_bytes
                    if remaining <= 0:
                        break
                    if info.is_dir() or info.file_size > _MAX_FILE_BYTES:
                        continue
                    # Skip ZIP symlinks.
                    if stat.S_ISLNK(info.external_attr >> 16):
                        continue
                    if info.compress_size > 0 and (info.file_size / info.compress_size) > _MAX_COMPRESSION_RATIO:
                        continue
                    if info.file_size > remaining:
                        break

                    target = (out_dir / info.filename).resolve()
                    if not target.is_relative_to(out_resolved):
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True)
                    per_file_limit = min(_MAX_FILE_BYTES, remaining)
                    data = None
                    size_exceeded = False
                    pwds = _COMMON_ZIP_PASSWORDS if (info.flag_bits & 0x01) else (b"",)
                    for pwd in pwds:
                        try:
                            with zf.open(info, pwd=pwd or None) as member_fp:
                                data = _stream_decompress(member_fp, per_file_limit)
                            break
                        except ValueError:
                            # Do not retry passwords when decompressed output exceeds size limits.
                            size_exceeded = True
                            data = None
                            break
                        except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
                            continue
                    if size_exceeded:
                        if per_file_limit < _MAX_FILE_BYTES:
                            break
                        continue
                    if data is not None:
                        if total_bytes + len(data) > total_limit:
                            break
                        target.write_bytes(data)
                        total_bytes += len(data)
                        extracted.append(str(target))
            return {
                "archive_type": "zip",
                "output_dir": str(out_dir),
                "extracted_files": extracted,
                "bytes_extracted": total_bytes,
            }

        if tarfile.is_tarfile(src):
            with tarfile.open(src, "r:*") as tf:
                count = 0
                for member in tf.getmembers():
                    if count >= _MAX_FILES:
                        break
                    remaining = total_limit - total_bytes
                    if remaining <= 0:
                        break
                    if not member.isfile() or member.issym() or member.islnk() or member.size > _MAX_FILE_BYTES:
                        continue
                    if member.size > remaining:
                        break
                    target = (out_dir / member.name).resolve()
                    if not target.is_relative_to(out_resolved):
                        continue
                    fobj = tf.extractfile(member)
                    if fobj is not None:
                        per_file_limit = min(_MAX_FILE_BYTES, remaining)
                        data = fobj.read(per_file_limit + 1)
                        if len(data) > _MAX_FILE_BYTES:
                            continue
                        if len(data) > remaining:
                            break
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                        total_bytes += len(data)
                        extracted.append(str(target))
                        count += 1
            return {
                "archive_type": "tar",
                "output_dir": str(out_dir),
                "extracted_files": extracted,
                "bytes_extracted": total_bytes,
            }

        suffix = src.suffix.lower()
        with src.open("rb") as raw_fp:
            magic = raw_fp.read(6)

        decompressed = None
        arch_type = None
        stream_limit = min(_MAX_FILE_BYTES, total_limit)
        if suffix == ".gz" or magic.startswith(b"\x1f\x8b"):
            arch_type = "gzip"
            with gzip.GzipFile(src, "rb") as gz_fp:
                decompressed = _stream_decompress(gz_fp, stream_limit)
        elif suffix == ".bz2" or magic.startswith(b"BZh"):
            arch_type = "bzip2"
            with bz2.BZ2File(src, "rb") as bz_fp:
                decompressed = _stream_decompress(bz_fp, stream_limit)
        elif suffix == ".xz" or magic.startswith(b"\xfd7zXZ\x00"):
            arch_type = "xz"
            with lzma.LZMAFile(src, "rb") as xz_fp:
                decompressed = _stream_decompress(xz_fp, stream_limit)

        if decompressed is not None and arch_type:
            stem = src.stem if src.stem else "unpacked.bin"
            target = (out_dir / stem).resolve()
            if target.is_relative_to(out_resolved):
                target.write_bytes(decompressed)
                total_bytes += len(decompressed)
                extracted.append(str(target))
            return {
                "archive_type": arch_type,
                "output_dir": str(out_dir),
                "extracted_files": extracted,
                "bytes_extracted": total_bytes,
            }
    except (zipfile.BadZipFile, tarfile.TarError, zlib.error, gzip.BadGzipFile, lzma.LZMAError, EOFError) as exc:
        raise ValueError(f"Malformed or corrupted archive {file_path}: {exc}") from exc

    return {
        "archive_type": None,
        "output_dir": str(out_dir),
        "extracted_files": [],
        "bytes_extracted": 0,
    }
