from __future__ import annotations

import hashlib
import os
import random
import shutil
import struct
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from disks import NOON, Item, exfat, fat, ntfs

from eviforge.modules.disk import DiskModule
from eviforge.modules.kinds import recognise

STORY = b"".join(b"line %05d of the story\n" % number for number in range(300))
NOISE = random.Random(4).randbytes(9000)
PHOTO = b"\xff\xd8\xff\xe0" + NOISE[:3000]
ONE_PIECE = "whole if it lay in one piece"


def sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def by_path(result: dict) -> dict[str, dict]:
    return {file["path"]: file for file in result["files"]}


def titles(result: dict) -> list[str]:
    return [item["title"] for item in result["findings"]]


@pytest.mark.parametrize("clusters", [400, 5000])
def test_fat_keeps_names_dates_and_contents(look, tmp_path: Path, clusters: int) -> None:
    items = [
        Item("hello.txt", b"hello stick\n", changed=datetime(2026, 2, 4, 1, 2, 4)),
        Item("Zürich – 東京 and a few more letters.txt", STORY),
        Item("split.bin", NOISE, split=True),
        Item("one cluster.txt", b"gone\n", deleted=True),
        Item("gone with the wind.txt", STORY, deleted=True),
        Item("trash can", deleted=True, inside=[Item("secret.csv", STORY[:900], deleted=True), Item("forgotten.txt", b"never marked itself\n")]),
        Item("papers", inside=[Item("plan.txt", b"step one\n")]),
    ]
    result = look(DiskModule, fat(items, clusters=clusters).save(tmp_path / "stick.img"))
    files = by_path(result)

    assert {path: (file["deleted"], file.get("state")) for path, file in files.items()} == {
        "hello.txt": (False, None), "Zürich – 東京 and a few more letters.txt": (False, None), "split.bin": (False, None), "papers": (False, None), "papers/plan.txt": (False, None),
        "one cluster.txt": (True, "whole"), "gone with the wind.txt": (True, ONE_PIECE), "trash can": (True, None), "trash can/secret.csv": (True, ONE_PIECE), "trash can/forgotten.txt": (True, "maybe overwritten"),
    }
    assert files["split.bin"]["sha256"] == sha(NOISE)
    assert files["gone with the wind.txt"]["sha256"] == files["Zürich – 東京 and a few more letters.txt"]["sha256"] == sha(STORY)
    # FAT writes local time and does not say which.
    assert (files["hello.txt"]["made"], files["hello.txt"]["changed"]) == ("2026-03-14T10:20:31", "2026-02-04T01:02:04")
    assert result["summary"] == f"1 partition ({'FAT12' if clusters == 400 else 'FAT16'}), 4 files, 4 deleted, 4 recovered"
    assert result["events"] and not any(event["zone_known"] for event in result["events"])


def test_fat32_finds_files_whose_place_was_half_erased(look, tmp_path: Path) -> None:
    items = [Item("hello.txt", b"hello\n"), Item("photo.jpg", PHOTO, deleted=True, at=66_000), Item("note.txt", STORY, deleted=True, at=66_100), Item("folder", deleted=True, at=66_300, inside=[Item("in it.txt", b"x\n", at=66_310, deleted=True)])]
    result = look(DiskModule, fat(items, clusters=70_000, wide=True, forget=True).save(tmp_path / "stick.img"))
    files = by_path(result)

    assert (files["photo.jpg"]["sha256"], files["photo.jpg"]["state"]) == (sha(PHOTO), ONE_PIECE)
    assert (files["note.txt"]["sha256"], files["note.txt"]["state"]) == (sha(STORY), "maybe from the wrong place")
    assert files["folder/in it.txt"]["sha256"] == sha(b"x\n")


def test_deleted_files_that_share_a_place_are_not_called_whole(look, tmp_path: Path) -> None:
    def shared(old_changed: datetime) -> dict[str, str]:
        items = [Item("old.txt", STORY, deleted=True, at=50, changed=old_changed), Item("new.txt", STORY, deleted=True, at=55, made=NOON + timedelta(hours=1))]
        return {path: file["state"] for path, file in by_path(look(DiskModule, fat(items).save(tmp_path / "stick.img"))).items()}

    assert shared(NOON) == {"old.txt": "maybe mixed with another file", "new.txt": ONE_PIECE}
    assert shared(NOON + timedelta(hours=2)) == {"old.txt": "maybe mixed with another file", "new.txt": "maybe mixed with another file"}


def test_exfat_keeps_time_zones_and_follows_the_table_of_deleted_files(look, tmp_path: Path) -> None:
    items = [
        Item("hello.txt", b"hello\n", made=datetime(2026, 2, 3, 23, 59, 59, 990000, tzinfo=timezone(timedelta(hours=2)))),
        Item("no zone.txt", b"local\n", made=NOON.replace(tzinfo=None)),
        Item("half written.bin", b"A" * 3000 + b"B" * 3000, written=3000),
        Item("gone in pieces.bin", NOISE, split=True, deleted=True),
        Item("trash", deleted=True, inside=[Item("forgotten.txt", b"still here\n")]),
    ]
    result = look(DiskModule, exfat(items).save(tmp_path / "stick.img"))
    files = by_path(result)

    assert files["hello.txt"]["made"] == "2026-02-03T21:59:59+00:00"
    assert files["no zone.txt"]["made"] == "2026-03-14T10:20:31"
    assert files["half written.bin"]["sha256"] == sha(b"A" * 3000 + bytes(3000))
    assert (files["gone in pieces.bin"]["sha256"], files["gone in pieces.bin"]["state"]) == (sha(NOISE), "whole")
    assert (files["trash/forgotten.txt"]["sha256"], files["trash/forgotten.txt"]["state"]) == (sha(b"still here\n"), "maybe overwritten")
    assert {(event["detail"], event["zone_known"]) for event in result["events"]} >= {("hello.txt", True), ("no zone.txt", False)}


def test_ntfs_reads_what_windows_would_read(look, tmp_path: Path) -> None:
    disk, contents = ntfs()
    result = look(DiskModule, disk.save(tmp_path / "laptop.img"))
    files = by_path(result)

    assert {path: files[path].get("sha256") for path in contents} == {path: sha(content) for path, content in contents.items()}
    assert (files["overwritten.txt"]["state"], files["half gone.txt"]["state"], files["gone.txt"]["state"]) == ("overwritten", "partly overwritten", "whole")
    # The bytes on the disk are not the bytes of the file, so there is no checksum to give.
    assert files["locked.txt"]["closed"] == "encrypted by Windows (EFS)" and "sha256" not in files["locked.txt"]
    assert files["notepad.exe"]["closed"] == "packed by Windows (CompactOS)" and "sha256" not in files["notepad.exe"]
    assert "setup.exe came from the internet" in titles(result)
    assert result["volumes"][0]["label"] == "Laptop"


@pytest.mark.parametrize("kind", ["ext2 -b 1024", "ext4 -b 1024", "ext4 -b 4096 -O inline_data -I 256", "ext4 -b 1024 -O meta_bg,^resize_inode,64bit"])
def test_ext_gives_back_every_file(look, tmp_path: Path, kind: str) -> None:
    tools = {name: shutil.which(name, path=f"/sbin:/usr/sbin:{os.environ['PATH']}") for name in ("mke2fs", "debugfs")}
    if not all(tools.values()):
        pytest.skip("mke2fs and debugfs are not installed")
    tree, image = tmp_path / "tree", tmp_path / "linux.img"
    (tree / "many").mkdir(parents=True)
    contents = {f"many/a rather long name, number {number}.txt": b"file %d\n" % number for number in range(90)} | {"story.txt": STORY, "noise.bin": NOISE * 9, "tiny.txt": b"tiny", "spills over.txt": STORY[:120]}
    for name, content in contents.items():
        (tree / name).write_bytes(content)
    with (tree / "holes.bin").open("wb") as file:
        file.write(b"start")
        file.seek(3_000_000)
        file.write(b"end")
    contents["holes.bin"] = (tree / "holes.bin").read_bytes()
    (tree / "link").symlink_to("many/nothing")
    name, *options = kind.split()
    with image.open("wb") as file:
        file.truncate(16 << 20)
    made = subprocess.run([tools["mke2fs"], "-q", "-F", "-t", name, *options, "-d", str(tree), str(image)], capture_output=True, text=True)
    if made.returncode:
        pytest.skip(f"mke2fs cannot make this kind: {made.stderr}")
    subprocess.run([tools["debugfs"], "-w", "-R", "rm noise.bin", str(image)], capture_output=True, check=True)

    files = by_path(look(DiskModule, image))
    assert {path: file.get("sha256") for path, file in files.items() if not file["deleted"] and not file["folder"]} == {path: sha(content) for path, content in contents.items() if path != "noise.bin"} | {"link": sha(b"many/nothing")}
    assert files["link"]["link_to"] == "many/nothing"
    assert files["noise.bin"]["deleted"]
    if name == "ext2":
        assert (files["noise.bin"]["sha256"], files["noise.bin"]["state"]) == (sha(NOISE * 9), "whole")
    else:
        assert files["noise.bin"]["state"] == "only the name is left"


def on_disk(parts: list[tuple[str, bytes]]) -> bytes:
    """A GPT disk with a copy of its table at the end."""
    rows, body, at = b"", b"", 2048
    for kind, content in parts:
        length = len(content) // 512
        rows += uuid.UUID(kind).bytes_le + bytes(16) + struct.pack("<QQQ", at, at + length - 1, 0) + bytes(72)
        body, at = body + content, at + length
    total = at + 40
    head = [struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, me, 0, 34, total - 34, bytes(16), table, 128, 128, 0).ljust(512, b"\0") for me, table in ((1, 2), (total - 1, total - 33))]
    first = bytearray(512)
    first[450], first[510:512] = 0xEE, b"\x55\xaa"
    first[454:462] = struct.pack("<II", 1, total - 1)
    return ((bytes(first) + head[0] + rows).ljust(2048 * 512, b"\0") + body).ljust((total - 33) * 512, b"\0") + rows.ljust(32 * 512, b"\0") + head[1]


def test_a_disk_says_what_was_not_examined(look, tmp_path: Path) -> None:
    stick = fat([Item("hello.txt", b"hello\n")]).save(tmp_path / "stick.img").read_bytes()
    mac = (bytes(32) + b"NXSB").ljust(1 << 20, b"m")
    data = on_disk([("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", stick), ("7c3457ef-0000-11aa-aa11-00306543ecac", mac)])

    whole = look(DiskModule, ("disk.img", data))
    assert whole["summary"] == "2 partitions (FAT12, APFS), 1 file, 0 deleted, 0 recovered"
    assert titles(whole) == ["Partition 2 of disk.img was not examined"]

    # Somebody wiped the start of the disk. The copy of the table at the end is enough.
    wiped = look(DiskModule, ("disk.img", bytes(17 * 1024) + data[17 * 1024:]))
    assert wiped["files"] == whole["files"]

    cut = look(DiskModule, ("disk.img", data[: 2048 * 512 + len(stick) - 4096]))
    assert "Partition 1 of disk.img is cut off" in titles(cut) and "Partition 2 of disk.img is cut off" in titles(cut)

    locked = bytearray(stick)
    locked[424:440] = uuid.UUID("4967d63b-2e29-4ad8-8399-f6a339e3d001").bytes_le
    assert titles(look(DiskModule, ("locked.img", bytes(locked)))) == ["Partition 1 of locked.img is encrypted with BitLocker"]

    virtual = look(DiskModule, ("box.qcow2", b"QFI\xfb" + bytes(600)))
    assert titles(virtual) == ["The files in box.qcow2 were not examined"]


def test_a_destroyed_first_sector_is_read_from_its_copy(look, tmp_path: Path) -> None:
    whole = exfat([Item("hello.txt", b"hello\n")]).save(tmp_path / "stick.img")
    wiped = tmp_path / "wiped.img"
    wiped.write_bytes(bytes(512) + whole.read_bytes()[512:])

    assert recognise(wiped).family == "disk"
    result = look(DiskModule, wiped)
    assert result["files"] == look(DiskModule, whole)["files"]
    assert titles(result) == ["The first sector of partition 1 of wiped.img is destroyed"]


def test_wanted_files_are_saved_and_nothing_doubles(case, tmp_path: Path) -> None:
    items = [Item("hello.txt", b"hello\n"), Item("gone.txt", b"gone\n", deleted=True), Item("papers", inside=[Item("plan.txt", b"plan\n"), Item("list.txt", b"list\n")])]
    evidence = case.add("stick.img", fat(items).save(tmp_path / "stick.img").read_bytes())

    assert case.run("disk", evidence)["status"] == "COMPLETED"
    assert case.recovered("disk", evidence) == ["001-gone.txt"]

    case.run("disk", evidence, take=["papers", "no such file.txt"])
    assert case.recovered("disk", evidence) == ["001-gone.txt", "002-plan.txt", "003-list.txt"]
    assert case.result("disk", evidence)["not_found"] == ["no such file.txt"]

    # Earlier wishes stay, and files with another number do not remain next to the new ones.
    case.run("disk", evidence, take="hello.txt")
    assert case.recovered("disk", evidence) == ["001-hello.txt", "002-gone.txt", "003-plan.txt", "004-list.txt"]
    assert (case.folder / "disk" / evidence / "001-hello.txt").read_bytes() == b"hello\n"
