#!/usr/bin/env python3
"""将 metowolf/iplist 合并编译为 PAapp 使用的紧凑二进制离线 IP 归属地库。"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import struct
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

SOURCE_ARCHIVE_URL = "https://github.com/metowolf/iplist/archive/refs/heads/master.zip"
DEFAULT_RELEASE_REPO = "Moran-OTL/PAapp-Releases"
DEFAULT_RELEASE_TAG = "ip-geo-latest"
MAGIC = b"PAIP"
FORMAT_VERSION = 1

LINK_RE = re.compile(r"^\|\s*([^|]+?)\s*\|\s*https?://[^|]+/(data/[^|\s]+\.txt)\s*\|$")
ISP_NAME_MAP = {
    "中国电信": "电信",
    "中国移动": "移动",
    "中国联通": "联通",
    "中国教育网": "教育网",
    "中国科技网": "科技网",
    "彭博士": "鹏博士",
}
PROVINCE_SUFFIXES = (
    "维吾尔自治区",
    "壮族自治区",
    "回族自治区",
    "特别行政区",
    "自治区",
    "省",
    "市",
)
CITY_SUFFIXES = (
    "特别行政区",
    "自治州",
    "地区",
    "盟",
    "市",
)
DIRECT_CITIES = {"北京", "天津", "上海", "重庆"}


@dataclass(frozen=True)
class RawInterval:
    start: int
    end: int
    priority: int
    value: object


class SourceTree:
    """统一读取本地目录或 zip 归档中的 metowolf/iplist 文件。"""

    def __init__(self, root_dir: Path | None, archive: zipfile.ZipFile | None, prefix: str = ""):
        self._root_dir = root_dir
        self._archive = archive
        self._prefix = prefix

    def read_text(self, rel_path: str) -> str | None:
        rel = rel_path.lstrip("/")
        if self._root_dir is not None:
            path = self._root_dir / rel
            return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None
        assert self._archive is not None
        member = f"{self._prefix}{rel}"
        try:
            return self._archive.read(member).decode("utf-8", errors="replace")
        except KeyError:
            return None

    def close(self) -> None:
        if self._archive is not None:
            self._archive.close()


def open_source(source_dir: Path | None, archive_url: str) -> SourceTree:
    if source_dir is not None:
        return SourceTree(root_dir=source_dir, archive=None)
    req = urllib.request.Request(archive_url, headers={"User-Agent": "PAapp-IpGeoBuilder/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        raw = resp.read()
    zf = zipfile.ZipFile(io.BytesIO(raw))
    names = zf.namelist()
    prefix = names[0].split("/", 1)[0] + "/" if names and "/" in names[0] else ""
    return SourceTree(root_dir=None, archive=zf, prefix=prefix)


def simplify_region(name: str, suffixes: tuple[str, ...]) -> str:
    value = name.strip()
    for suffix in suffixes:
        if len(value) > len(suffix) and value.endswith(suffix):
            return value[: -len(suffix)]
    return value


def parse_cidr_file(text: str | None) -> list[tuple[int, int]]:
    if not text:
        return []
    result: list[tuple[int, int]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" in line:
            continue
        try:
            net = ipaddress.IPv4Network(line, strict=False)
        except ValueError:
            continue
        result.append((int(net.network_address), int(net.broadcast_address)))
    return result


def parse_country_index(tree: SourceTree) -> list[tuple[str, str]]:
    text = tree.read_text("docs/country.md") or ""
    entries: list[tuple[str, str]] = []
    for line in text.splitlines():
        m = LINK_RE.match(line.strip())
        if not m:
            continue
        name = m.group(1).strip()
        rel = m.group(2).strip()
        if name and rel.startswith("data/country/"):
            entries.append((name, rel))
    return entries


def parse_cncity_index(tree: SourceTree) -> tuple[list[tuple[str, str]], list[tuple[tuple[str, str], str]]]:
    text = tree.read_text("docs/cncity.md") or ""
    lines = [ln.strip() for ln in text.splitlines()]
    provinces: list[tuple[str, str]] = []
    cities: list[tuple[tuple[str, str], str]] = []
    current_province = ""
    i = 0
    while i < len(lines):
        m = LINK_RE.match(lines[i])
        if m:
            label, rel = m.group(1).strip(), m.group(2).strip()
            is_header = i + 1 < len(lines) and lines[i + 1].startswith("|---")
            if is_header:
                if rel.endswith("/100000.txt") or label == "中国":
                    current_province = ""
                else:
                    current_province = simplify_region(label, PROVINCE_SUFFIXES)
                    provinces.append((current_province, rel))
            elif current_province and rel.startswith("data/cncity/"):
                city_name = simplify_region(label, CITY_SUFFIXES)
                cities.append(((current_province, city_name), rel))
        i += 1
    return provinces, cities


def parse_isp_index(tree: SourceTree) -> list[tuple[str, str, int]]:
    text = tree.read_text("README.md") or ""
    entries: list[tuple[str, str, int]] = []
    priority = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("### "):
            if "运营商" in line:
                priority = 1
            elif "公有云" in line:
                priority = 2
            else:
                priority = 0
            continue
        if priority <= 0:
            continue
        m = LINK_RE.match(line)
        if not m:
            continue
        raw_name, rel = m.group(1).strip(), m.group(2).strip()
        if rel.startswith("data/isp/"):
            entries.append((ISP_NAME_MAP.get(raw_name, raw_name), rel, priority))
    return entries


def flatten_layer(intervals: list[RawInterval]) -> list[tuple[int, int, object]]:
    """把同一层可能重叠的区间按优先级压平为严格升序且互不重叠的区间。"""
    if not intervals:
        return []
    events: list[tuple[int, int, int, int, object]] = []
    for idx, item in enumerate(intervals):
        events.append((item.start, 1, item.priority, idx, item.value))
        events.append((item.end + 1, 0, item.priority, idx, item.value))
    events.sort(key=lambda e: (e[0], e[1]))

    active: dict[int, tuple[int, object]] = {}
    out: list[tuple[int, int, object]] = []
    i = 0
    n = len(events)
    while i < n:
        pos = events[i][0]
        while i < n and events[i][0] == pos:
            _, kind, prio, idx, val = events[i]
            if kind == 1:
                active[idx] = (prio, val)
            else:
                active.pop(idx, None)
            i += 1
        if i >= n or not active:
            continue
        next_pos = events[i][0]
        if next_pos <= pos:
            continue
        best_val = max(active.values(), key=lambda x: x[0])[1]
        seg_end = next_pos - 1
        if out and out[-1][2] == best_val and out[-1][1] + 1 == pos:
            out[-1] = (out[-1][0], seg_end, best_val)
        else:
            out.append((pos, seg_end, best_val))
    return out


def format_label(
    country: str | None,
    province: str | None,
    city_pair: tuple[str, str] | None,
    isp: str | None,
) -> str:
    parts: list[str] = []
    if city_pair is not None:
        prov, city = city_pair
        if prov:
            parts.append(prov)
        if city and city != prov and prov not in DIRECT_CITIES:
            parts.append(city)
    elif province:
        parts.append(province)
    elif country:
        parts.append(country)
    if isp:
        parts.append(isp)
    return " · ".join(parts)


def merge_layers(
    countries: list[tuple[int, int, object]],
    provinces: list[tuple[int, int, object]],
    cities: list[tuple[int, int, object]],
    isps: list[tuple[int, int, object]],
) -> list[tuple[int, int, str]]:
    layers = [countries, provinces, cities, isps]
    ptrs = [0, 0, 0, 0]
    lens = [len(layer) for layer in layers]
    merged: list[tuple[int, int, str]] = []

    while True:
        cur = None
        for idx in range(4):
            if ptrs[idx] < lens[idx]:
                start = layers[idx][ptrs[idx]][0]
                if cur is None or start < cur:
                    cur = start
        if cur is None:
            break

        while cur is not None:
            next_break = None
            vals: list[object | None] = [None, None, None, None]
            has_active = False
            for idx in range(4):
                p = ptrs[idx]
                layer = layers[idx]
                while p < lens[idx] and layer[p][1] < cur:
                    p += 1
                ptrs[idx] = p
                if p < lens[idx]:
                    s, e, v = layer[p]
                    if s <= cur <= e:
                        vals[idx] = v
                        has_active = True
                        cand = e + 1
                    else:
                        cand = s
                    if next_break is None or cand < next_break:
                        next_break = cand

            if not has_active:
                cur = next_break
                continue
            assert next_break is not None
            seg_end = next_break - 1
            label = format_label(vals[0], vals[1], vals[2], vals[3])
            if label:
                if merged and merged[-1][2] == label and merged[-1][1] + 1 == cur:
                    merged[-1] = (merged[-1][0], seg_end, label)
                else:
                    merged.append((cur, seg_end, label))
            cur = next_break
    return merged


def encode_binary(ranges: list[tuple[int, int, str]], version_int: int) -> tuple[bytes, int]:
    label_to_id: dict[str, int] = {}
    labels: list[str] = []
    for _, _, label in ranges:
        if label not in label_to_id:
            label_to_id[label] = len(labels)
            labels.append(label)
    if len(labels) > 65535:
        raise RuntimeError(f"标签数量超过 uint16 上限：{len(labels)}")

    buf = bytearray()
    buf.extend(MAGIC)
    buf.extend(struct.pack(">HIII", FORMAT_VERSION, version_int, len(ranges), len(labels)))
    buf.extend(b"\x00" * 14)
    for label in labels:
        raw = label.encode("utf-8")
        buf.extend(struct.pack(">H", len(raw)))
        buf.extend(raw)
    for start, end, label in ranges:
        buf.extend(struct.pack(">IIH", start, end, label_to_id[label]))
    return bytes(buf), len(labels)


def build_database(tree: SourceTree, version_int: int) -> tuple[bytes, int, int]:
    country_raw: list[RawInterval] = []
    for name, rel in parse_country_index(tree):
        for start, end in parse_cidr_file(tree.read_text(rel)):
            country_raw.append(RawInterval(start, end, 1, name))

    prov_index, city_index = parse_cncity_index(tree)
    prov_raw: list[RawInterval] = []
    for prov, rel in prov_index:
        for start, end in parse_cidr_file(tree.read_text(rel)):
            prov_raw.append(RawInterval(start, end, 1, prov))

    city_raw: list[RawInterval] = []
    for pair, rel in city_index:
        for start, end in parse_cidr_file(tree.read_text(rel)):
            city_raw.append(RawInterval(start, end, 1, pair))

    isp_raw: list[RawInterval] = []
    for name, rel, prio in parse_isp_index(tree):
        for start, end in parse_cidr_file(tree.read_text(rel)):
            isp_raw.append(RawInterval(start, end, prio, name))

    merged = merge_layers(
        flatten_layer(country_raw),
        flatten_layer(prov_raw),
        flatten_layer(city_raw),
        flatten_layer(isp_raw),
    )
    if not merged:
        raise RuntimeError("未解析到任何有效 IP 段，请检查数据源")
    payload, label_count = encode_binary(merged, version_int)
    return payload, len(merged), label_count


def main() -> None:
    parser = argparse.ArgumentParser(description="构建 PAapp 离线 IP 归属地库")
    parser.add_argument("--source-dir", type=Path, default=None, help="本地 metowolf/iplist 仓库目录")
    parser.add_argument("--archive-url", default=SOURCE_ARCHIVE_URL, help="metowolf/iplist 归档地址")
    parser.add_argument("--out-dir", type=Path, default=Path("dist"), help="输出目录")
    parser.add_argument("--manifest-path", type=Path, default=Path("ip_geo.json"), help="清单输出路径")
    parser.add_argument("--repo", default=DEFAULT_RELEASE_REPO, help="Release 仓库名")
    parser.add_argument("--tag", default=DEFAULT_RELEASE_TAG, help="Release 标签名")
    parser.add_argument("--date", default=None, help="覆盖发布日期 YYYY-MM-DD")
    args = parser.parse_args()

    today = args.date or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    version_int = int(today.replace("-", ""))

    tree = open_source(args.source_dir, args.archive_url)
    try:
        raw_bin, range_count, label_count = build_database(tree, version_int)
    finally:
        tree.close()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    gz_path = args.out_dir / "ip_geo.bin.gz"
    gz_bytes = gzip.compress(raw_bin, compresslevel=9, mtime=0)
    gz_path.write_bytes(gz_bytes)

    sha256 = hashlib.sha256(gz_bytes).hexdigest()
    manifest = {
        "version": version_int,
        "formatVersion": FORMAT_VERSION,
        "updatedAt": today,
        "downloadUrl": f"https://github.com/{args.repo}/releases/download/{args.tag}/ip_geo.bin.gz",
        "sha256": sha256,
        "fileSizeBytes": len(gz_bytes),
        "rawSizeBytes": len(raw_bin),
        "rangeCount": range_count,
        "labelCount": label_count,
        "source": "metowolf/iplist",
    }
    args.manifest_path.parent.mkdir(parents=True, exist_ok=True)
    args.manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        f"Built {gz_path} ({len(gz_bytes)} B gzip / {len(raw_bin)} B raw, "
        f"{range_count} ranges, {label_count} labels, sha256={sha256[:12]}...)",
    )


if __name__ == "__main__":
    main()
