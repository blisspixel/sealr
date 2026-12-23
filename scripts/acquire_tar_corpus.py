#!/usr/bin/env python3
"""Curate and fetch bounded TAR corpus artifacts without extracting archives."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

MANIFEST_SCHEMA = "sealr.tar-corpus.v1"
SELECTION_SEED = "sealr.tar-census-pilot.v1"
UPSTREAM_REPO = "https://github.com/haampie/tar-minefield"
UPSTREAM_COMMIT = "d56b76fa5081b0776e44484d2bef76ac9e279f12"
UPSTREAM_PARENT_DOI = "10.5281/zenodo.23617964"
UPSTREAM_VERSION_DOI = "10.5281/zenodo.23732241"
QUERY_DATE = "2026-12-23"
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
MAX_LIST_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
CHUNK_BYTES = 64 * 1024
USER_AGENT = "sealr-tar-compatibility-lab/1"

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

LIST_URLS = {
    "pypi": (
        "contrib/data/pypi/2026-10-24/sample.jsonl",
        f"https://raw.githubusercontent.com/haampie/tar-minefield/{UPSTREAM_COMMIT}/contrib/data/pypi/2026-10-24/sample.jsonl",
    ),
    "crates": (
        "contrib/data/crates/2026-10-25/sample.jsonl",
        f"https://raw.githubusercontent.com/haampie/tar-minefield/{UPSTREAM_COMMIT}/contrib/data/crates/2026-10-25/sample.jsonl",
    ),
}

ALLOWED_HOSTS = {
    "pypi": "files.pythonhosted.org",
    "crates": "static.crates.io",
}


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError(f"HTTP redirect rejected ({code}) -> {newurl}")


OPENER = urllib.request.build_opener(NoRedirectHandler())


@dataclass(frozen=True)
class Candidate:
    origin: str
    package: str
    version: str
    filename: str
    url: str
    sha256: str
    declared_size: int | None
    upload_time: str
    rank_key: str


@dataclass(frozen=True)
class AttemptResult:
    status: str  # "ok", "oversize", "unavailable"
    size: int
    detail: str


def validate_url(origin: str, url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError(f"non-HTTPS URL rejected: {url}")
    expected_host = ALLOWED_HOSTS[origin]
    if parsed.netloc != expected_host:
        raise ValueError(f"disallowed host {parsed.netloc!r} for {origin}: {url}")
    if parsed.query or parsed.fragment:
        raise ValueError(f"URL query/fragment rejected: {url}")
    if origin == "crates" and not parsed.path.startswith("/crates/"):
        raise ValueError(f"crates URL must start with /crates/: {url}")
    filename = parsed.path.rsplit("/", 1)[-1]
    expected_ext = ".tar.gz" if origin == "pypi" else ".crate"
    if not filename.endswith(expected_ext) or not filename or len(filename) > 512:
        raise ValueError(f"unexpected filename {filename!r} for {origin}")
    return filename


def download_bounded_bytes(url: str, max_bytes: int) -> bytes:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != "raw.githubusercontent.com":
        raise ValueError(f"unexpected list host: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with OPENER.open(req, timeout=60) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status} fetching {url}")
        cl = resp.headers.get("Content-Length")
        if cl is not None and int(cl) > max_bytes:
            raise RuntimeError(f"response exceeds {max_bytes}-byte cap")
        buf = bytearray()
        while True:
            chunk = resp.read(CHUNK_BYTES)
            if not chunk:
                break
            if len(buf) + len(chunk) > max_bytes:
                raise RuntimeError(f"stream exceeded {max_bytes}-byte cap")
            buf.extend(chunk)
        return bytes(buf)


def verify_existing(dest: Path, expected_sha256: str, expected_size: int | None, max_bytes: int) -> int | None:
    if not dest.is_file():
        return None
    size = dest.stat().st_size
    if size <= 0 or size > max_bytes:
        dest.unlink(missing_ok=True)
        return None
    if expected_size is not None and size != expected_size:
        dest.unlink(missing_ok=True)
        return None
    h = hashlib.sha256()
    with dest.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    if h.hexdigest() != expected_sha256:
        dest.unlink(missing_ok=True)
        return None
    return size


def fetch_candidate(
    origin: str,
    url: str,
    sha256: str,
    declared_size: int | None,
    dest: Path,
    max_bytes: int,
) -> AttemptResult:
    if declared_size is not None:
        if declared_size <= 0 or declared_size > max_bytes:
            return AttemptResult("oversize", declared_size, "declared size outside limit")

    cached_size = verify_existing(dest, sha256, declared_size, max_bytes)
    if cached_size is not None:
        return AttemptResult("ok", cached_size, "cached")

    dest.parent.mkdir(parents=True, exist_ok=True)
    last_error = ""
    for attempt in range(2):
        fd, tmp_name = tempfile.mkstemp(prefix=".part-", dir=dest.parent)
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with OPENER.open(req, timeout=45) as resp:
                if resp.status != 200:
                    tmp_path.unlink(missing_ok=True)
                    return AttemptResult("unavailable", 0, f"HTTP {resp.status}")
                cl_raw = resp.headers.get("Content-Length")
                if cl_raw is not None:
                    cl = int(cl_raw)
                    if cl <= 0 or cl > max_bytes:
                        tmp_path.unlink(missing_ok=True)
                        return AttemptResult("oversize", cl, "Content-Length outside limit")
                    if declared_size is not None and cl != declared_size:
                        tmp_path.unlink(missing_ok=True)
                        return AttemptResult("unavailable", cl, "Content-Length mismatch")

                h = hashlib.sha256()
                written = 0
                with tmp_path.open("wb") as out:
                    while True:
                        chunk = resp.read(CHUNK_BYTES)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_bytes:
                            out.close()
                            tmp_path.unlink(missing_ok=True)
                            return AttemptResult("oversize", written, "stream exceeded max_bytes")
                        if declared_size is not None and written > declared_size:
                            out.close()
                            tmp_path.unlink(missing_ok=True)
                            return AttemptResult("unavailable", written, "stream exceeded declared size")
                        h.update(chunk)
                        out.write(chunk)
                if written <= 0:
                    tmp_path.unlink(missing_ok=True)
                    return AttemptResult("unavailable", 0, "empty response")
                if declared_size is not None and written != declared_size:
                    tmp_path.unlink(missing_ok=True)
                    return AttemptResult("unavailable", written, "size mismatch")
                if h.hexdigest() != sha256:
                    tmp_path.unlink(missing_ok=True)
                    return AttemptResult("unavailable", written, "sha256 mismatch")
                os.replace(tmp_path, dest)
                return AttemptResult("ok", written, "downloaded")
        except urllib.error.HTTPError as err:
            tmp_path.unlink(missing_ok=True)
            last_error = f"HTTP {err.code}"
            if err.code in (403, 404, 410):
                return AttemptResult("unavailable", 0, last_error)
        except Exception as exc:  # noqa: BLE001
            tmp_path.unlink(missing_ok=True)
            last_error = str(exc)
        if attempt == 0:
            continue
    return AttemptResult("unavailable", 0, last_error or "download failed")


def load_candidates(origin: str, max_bytes: int) -> tuple[str, str, int, list[Candidate], int, int]:
    rel_path, list_url = LIST_URLS[origin]
    raw = download_bounded_bytes(list_url, MAX_LIST_BYTES)
    list_sha256 = hashlib.sha256(raw).hexdigest()
    lines = [line for line in raw.decode("utf-8").splitlines() if line.strip()]
    seen_sha: set[str] = set()
    candidates: list[Candidate] = []
    pre_oversize = 0
    skipped_non_tar_gz = 0
    for line_no, line in enumerate(lines, start=1):
        row = json.loads(line)
        package = str(row["package"])
        version = str(row["version"])
        sha256 = str(row["sha256"]).lower()
        url = str(row["url"])
        upload_time = str(row.get("upload_time") or "")
        if not SHA256_RE.fullmatch(sha256):
            raise ValueError(f"{origin} line {line_no}: invalid sha256 {sha256!r}")
        if sha256 in seen_sha:
            continue
        seen_sha.add(sha256)
        if origin == "pypi" and not urllib.parse.urlsplit(url).path.endswith(".tar.gz"):
            skipped_non_tar_gz += 1
            continue
        filename = validate_url(origin, url)
        raw_size = row.get("size")
        declared_size: int | None = None
        if raw_size is not None:
            declared_size = int(raw_size)
            if declared_size <= 0 or declared_size > max_bytes:
                pre_oversize += 1
                continue
        rank_input = f"{SELECTION_SEED}:{origin}:{sha256}".encode("utf-8")
        rank_key = hashlib.sha256(rank_input).hexdigest()
        candidates.append(
            Candidate(
                origin=origin,
                package=package,
                version=version,
                filename=filename,
                url=url,
                sha256=sha256,
                declared_size=declared_size,
                upload_time=upload_time,
                rank_key=rank_key,
            )
        )
    candidates.sort(key=lambda c: (c.rank_key, c.sha256))
    return rel_path, list_sha256, len(lines), candidates, pre_oversize, skipped_non_tar_gz


def curate(
    out_manifest: Path,
    cache_dir: Path,
    pypi_count: int,
    crates_count: int,
    max_bytes: int,
    workers: int,
) -> None:
    targets = {"pypi": pypi_count, "crates": crates_count}
    sources_meta: dict[str, dict[str, object]] = {}
    selected_entries: list[dict[str, object]] = []

    for origin in ("pypi", "crates"):
        target = targets[origin]
        (
            rel_path,
            list_sha256,
            list_entries,
            candidates,
            skipped_oversize,
            skipped_non_tar_gz,
        ) = load_candidates(origin, max_bytes)
        skipped_unavailable = 0
        chosen: list[dict[str, object]] = []
        idx = 0
        total = len(candidates)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            while len(chosen) < target and idx < total:
                remaining = target - len(chosen)
                batch_len = min(total - idx, max(remaining + min(remaining // 20 + 8, 64), workers))
                batch = candidates[idx : idx + batch_len]
                idx += batch_len
                results = list(
                    pool.map(
                        lambda c: fetch_candidate(
                            c.origin,
                            c.url,
                            c.sha256,
                            c.declared_size,
                            cache_dir / c.origin / c.sha256,
                            max_bytes,
                        ),
                        batch,
                    )
                )
                for cand, res in zip(batch, results, strict=True):
                    if res.status == "ok":
                        chosen.append(
                            {
                                "origin": cand.origin,
                                "package": cand.package,
                                "version": cand.version,
                                "filename": cand.filename,
                                "url": cand.url,
                                "sha256": cand.sha256,
                                "size": res.size,
                                "upload_time": cand.upload_time,
                            }
                        )
                        if len(chosen) >= target:
                            break
                    elif res.status == "oversize":
                        skipped_oversize += 1
                    else:
                        skipped_unavailable += 1
                print(
                    f"[{origin}] chosen={len(chosen)}/{target} "
                    f"skipped_unavailable={skipped_unavailable} skipped_oversize={skipped_oversize}",
                    flush=True,
                )

        if len(chosen) != target:
            raise RuntimeError(
                f"could only acquire {len(chosen)} of {target} {origin} artifacts"
            )
        selected_entries.extend(chosen)
        sources_meta[origin] = {
            "list_path": rel_path,
            "list_sha256": list_sha256,
            "list_entries": list_entries,
            "selected_count": len(chosen),
            "skipped_non_tar_gz": skipped_non_tar_gz,
            "skipped_unavailable": skipped_unavailable,
            "skipped_oversize": skipped_oversize,
        }

    selected_entries.sort(key=lambda e: (str(e["origin"]), str(e["filename"]), str(e["sha256"])))
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "query_date": QUERY_DATE,
        "selection_seed": SELECTION_SEED,
        "selection_method": (
            f"deterministic SHA-256 rank under seed {SELECTION_SEED!r} over pinned "
            f"haampie/tar-minefield sample lists ({pypi_count} PyPI sdists, "
            f"{crates_count} crates.io crates, max {max_bytes} bytes each)"
        ),
        "upstream_repo": UPSTREAM_REPO,
        "upstream_commit": UPSTREAM_COMMIT,
        "upstream_parent_doi": UPSTREAM_PARENT_DOI,
        "upstream_version_doi": UPSTREAM_VERSION_DOI,
        "sources": sources_meta,
        "entries": selected_entries,
    }
    out_manifest.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(manifest, indent=2) + "\n"
    out_manifest.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {out_manifest} with {len(selected_entries)} entries")


def fetch_from_manifest(manifest_path: Path, cache_dir: Path, workers: int) -> None:
    raw = manifest_path.read_bytes()
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest exceeds {MAX_MANIFEST_BYTES}-byte limit")
    manifest = json.loads(raw.decode("utf-8"))
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise ValueError(f"unsupported manifest schema: {manifest.get('schema')!r}")
    entries = manifest["entries"]

    def _one(entry: dict[str, object]) -> tuple[str, AttemptResult]:
        origin = str(entry["origin"])
        url = str(entry["url"])
        sha256 = str(entry["sha256"])
        size = int(entry["size"])
        validate_url(origin, url)
        if not SHA256_RE.fullmatch(sha256):
            raise ValueError(f"invalid sha256 in manifest: {sha256!r}")
        res = fetch_candidate(origin, url, sha256, size, cache_dir / origin / sha256, DEFAULT_MAX_BYTES)
        return str(entry["filename"]), res

    failures = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for filename, res in pool.map(_one, entries):
            if res.status != "ok":
                failures.append(f"{filename}: {res.status} ({res.detail})")
    if failures:
        raise RuntimeError("failed to fetch artifacts:\n" + "\n".join(failures[:20]))
    print(f"verified {len(entries)} cached artifacts in {cache_dir}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_curate = sub.add_parser("curate")
    p_curate.add_argument("--out-manifest", type=Path, required=True)
    p_curate.add_argument("--cache", type=Path, required=True)
    p_curate.add_argument("--pypi-count", type=int, default=1000)
    p_curate.add_argument("--crates-count", type=int, default=500)
    p_curate.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    p_curate.add_argument("--workers", type=int, default=8)

    p_fetch = sub.add_parser("fetch")
    p_fetch.add_argument("--manifest", type=Path, required=True)
    p_fetch.add_argument("--cache", type=Path, required=True)
    p_fetch.add_argument("--workers", type=int, default=8)

    args = parser.parse_args()
    if args.cmd == "curate":
        curate(
            args.out_manifest,
            args.cache,
            args.pypi_count,
            args.crates_count,
            args.max_bytes,
            args.workers,
        )
    else:
        fetch_from_manifest(args.manifest, args.cache, args.workers)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
