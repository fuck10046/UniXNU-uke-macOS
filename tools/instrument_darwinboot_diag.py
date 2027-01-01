#!/usr/bin/env python3
"""Temporary diagnostic patch for the uke UEFI build.

The platform's global PcdDebugPrintErrorLevel (0x8007EE0F) does not include
DEBUG_INFO (0x40), so UniXNU's own UniXNULog lines never reach the Advanced
Logger buffer exported by Tools -> Advanced Logger. Raise UniXNU's
FixedAtBuild debug level to DEBUG_ERROR so its lines are captured, and add
stage markers to DarwinBoot's Boot() failure paths. Run from the workflow
workspace root; relative paths are used intentionally.
"""

from pathlib import Path


def instrument_darwinboot(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    if "DARWINBOOT_FAIL_STEP_DIAG" in text:
        return "already patched"

    old = (
        "  UINT64                          Video[6];\n\n"
        "  (VOID)This;\n"
        "  if ((Request == NULL) || (Request->Volume == NULL) || (Request->KernelPath == NULL)) { return EFI_INVALID_PARAMETER; }\n"
    )
    new = (
        "  UINT64                          Video[6];\n"
        "  UINTN                           FailStep;\n\n"
        "  (VOID)This;\n"
        "  FailStep = 0;\n"
        "  WindowSize = 0;\n"
        "  if ((Request == NULL) || (Request->Volume == NULL) || (Request->KernelPath == NULL)) {\n"
        '    DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG request Request=0x%lx Volume=0x%lx KernelPath=0x%lx\\n",\n'
        "            (UINT64)(UINTN)Request,\n"
        "            (UINT64)(UINTN)((Request != NULL) ? Request->Volume : NULL),\n"
        "            (UINT64)(UINTN)((Request != NULL) ? Request->KernelPath : NULL)));\n"
        "    return EFI_INVALID_PARAMETER;\n"
        "  }\n"
        '  DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG begin KernelPath=0x%lx\\n", (UINT64)(UINTN)Request->KernelPath));\n'
    )
    assert text.count(old) == 1, "DarwinBoot guard anchor not found"
    text = text.replace(old, new, 1)

    helper_anchor = (
        "STATIC UINT32 U32 (CONST VOID *P) { return ReadUnaligned32 ((CONST UINT32 *)P); }\n"
        "STATIC UINT64 U64 (CONST VOID *P) { return ReadUnaligned64 ((CONST UINT64 *)P); }\n"
    )
    helper_add = (
        "\nSTATIC\nUINT64\nDiagFnv1a (\n  IN CONST UINT8  *Data,\n  IN UINTN        Size\n  )\n{\n"
        "  UINT64  Hash;\n"
        "  UINTN   Index;\n\n"
        "  Hash = 1469598103934665603ULL;\n"
        "  for (Index = 0; Index < Size; Index++) {\n"
        "    Hash ^= Data[Index];\n"
        "    Hash *= 1099511628211ULL;\n"
        "  }\n"
        "  return Hash;\n"
        "}\n"
    )
    assert text.count(helper_anchor) == 1, "DarwinBoot U32/U64 helper anchor not found"
    text = text.replace(helper_anchor, helper_anchor + helper_add, 1)

    replacements = [
        (
            "  Status = gBS->HandleProtocol (Request->Volume, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);\n",
            "  FailStep = 1;\n  Status = gBS->HandleProtocol (Request->Volume, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);\n",
        ),
        (
            "  Status = Fs->OpenVolume (Fs, &Root);\n",
            "  FailStep = 2;\n  Status = Fs->OpenVolume (Fs, &Root);\n",
        ),
        (
            "  Status = ReadKernel (Root, Request->KernelPath, &Image, &ImageSize);\n",
            "  FailStep = 3;\n  Status = ReadKernel (Root, Request->KernelPath, &Image, &ImageSize);\n",
        ),
        (
            "  Status = ParseKernel (Image, ImageSize, &Kernel);\n",
            "  FailStep = 4;\n  Status = ParseKernel (Image, ImageSize, &Kernel);\n",
        ),
        (
            "  TreePath = AllocatePool (Length + 11 * sizeof (CHAR16));\n",
            "  FailStep = 5;\n  TreePath = AllocatePool (Length + 11 * sizeof (CHAR16));\n",
        ),
        (
            "  Status = ReadFile (Root, TreePath, SIZE_16MB, &Tree, &TreeSize);\n",
            "  FailStep = 6;\n  Status = ReadFile (Root, TreePath, SIZE_16MB, &Tree, &TreeSize);\n",
        ),
        (
            "  if (!AdtNode (Tree, TreeSize, &Offset, 0, 3, &RamdiskOffset, &TrustCacheOffset, &AddonOffset, &PolicyOffset, &WindowSize, &KeepPacked) || (Offset != TreeSize)) { Status = EFI_COMPROMISED_DATA; goto Fail; }\n",
            "  FailStep = 7;\n  if (!AdtNode (Tree, TreeSize, &Offset, 0, 3, &RamdiskOffset, &TrustCacheOffset, &AddonOffset, &PolicyOffset, &WindowSize, &KeepPacked) || (Offset != TreeSize)) { Status = EFI_COMPROMISED_DATA; goto Fail; }\n",
        ),
        (
            "  Status = ReadFile (Root, TreePath, SIZE_16MB, &TrustCaches, &TrustCacheSize);\n",
            "  FailStep = 8;\n  Status = ReadFile (Root, TreePath, SIZE_16MB, &TrustCaches, &TrustCacheSize);\n",
        ),
        (
            "  Status = ReadFile (Root, TreePath, SIZE_64MB, &Addon, &AddonSize);\n",
            "  FailStep = 9;\n  Status = ReadFile (Root, TreePath, SIZE_64MB, &Addon, &AddonSize);\n",
        ),
        (
            "  Status = ReadFile (Root, TreePath, SIZE_128MB, &Policies, &PolicySize);\n",
            "  FailStep = 10;\n  Status = ReadFile (Root, TreePath, SIZE_128MB, &Policies, &PolicySize);\n",
        ),
        (
            "  Status = ReadBootVideo (Video);\n",
            "  FailStep = 11;\n  Status = ReadBootVideo (Video);\n",
        ),
        (
            "  Status = AllocateWindow (&Kernel, WindowSize, &Address);\n",
            "  FailStep = 12;\n  Status = AllocateWindow (&Kernel, WindowSize, &Address);\n",
        ),
        (
            "  ArgsAddress = ALIGN_VALUE (Address + Kernel.End - Kernel.Base, SIZE_16KB);\n",
            "  FailStep = 13;\n  ArgsAddress = ALIGN_VALUE (Address + Kernel.End - Kernel.Base, SIZE_16KB);\n",
        ),
        (
            "  Status = GetMap (&Map, &Capacity, &MapSize, &Key, &Stride);\n",
            "  FailStep = 14;\n  Status = GetMap (&Map, &Capacity, &MapSize, &Key, &Stride);\n",
        ),
        (
            "Fail:\n  if (Root != NULL) { Root->Close (Root); }\n",
            'Fail:\n  DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG fail step=%u status=%r\\n", (UINT32)FailStep, Status));\n  if (Root != NULL) { Root->Close (Root); }\n',
        ),
        (
            "  Status = ReadFile (Root, Path, KERNEL_IMAGE_LIMIT, Image, ImageSize);\n  if (!EFI_ERROR (Status) || (Status != EFI_NOT_FOUND)) {\n    return Status;\n  }\n",
            '  Status = ReadFile (Root, Path, KERNEL_IMAGE_LIMIT, Image, ImageSize);\n  if (!EFI_ERROR (Status) || (Status != EFI_NOT_FOUND)) {\n    if (EFI_ERROR (Status)) {\n      DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG plain kernel read status=%r\\n", Status));\n    }\n    return Status;\n  }\n',
        ),
        (
            '  if (EFI_ERROR (Status)) {\n    Print (L"DARWINBOOT: %s and %s: %r\\n", Path, LzmaPath, Status);\n    FreePool (LzmaPath);\n    return Status;\n  }\n',
            '  if (EFI_ERROR (Status)) {\n    DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG lzma read status=%r\\n", Status));\n    Print (L"DARWINBOOT: %s and %s: %r\\n", Path, LzmaPath, Status);\n    FreePool (LzmaPath);\n    return Status;\n  }\n',
        ),
        (
            "  FreePool (LzmaPath);\n  Status = DecompressKernel (Compressed, CompressedSize, Image, ImageSize);\n  FreePool (Compressed);\n  return Status;\n",
            '  DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG lzma bytes=%lu fnv=%016lx first=%08x %08x last=%08x\\n",\n'
            '          (UINT64)CompressedSize,\n'
            '          DiagFnv1a ((CONST UINT8 *)Compressed, CompressedSize),\n'
            '          ReadUnaligned32 ((CONST UINT32 *)Compressed),\n'
            '          ReadUnaligned32 ((CONST UINT32 *)((CONST UINT8 *)Compressed + 4)),\n'
            '          ReadUnaligned32 ((CONST UINT32 *)((CONST UINT8 *)Compressed + CompressedSize - 4))));\n'
            '  for (UINTN ChunkOff = 0; ChunkOff < CompressedSize; ChunkOff += (4 * 1024 * 1024)) {\n'
            '    UINTN ChunkLen = CompressedSize - ChunkOff;\n'
            '    if (ChunkLen > (4 * 1024 * 1024)) {\n'
            '      ChunkLen = (4 * 1024 * 1024);\n'
            '    }\n'
            '    DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG chunk off=%lu len=%lu fnv=%016lx\\n",\n'
            '            (UINT64)ChunkOff, (UINT64)ChunkLen,\n'
            '            DiagFnv1a ((CONST UINT8 *)Compressed + ChunkOff, ChunkLen)));\n'
            '  }\n'
            '  FreePool (LzmaPath);\n  Status = DecompressKernel (Compressed, CompressedSize, Image, ImageSize);\n  if (EFI_ERROR (Status)) {\n    DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG decompress status=%r\\n", Status));\n  }\n  FreePool (Compressed);\n  return Status;\n',
        ),
        (
            '    Print (L"DARWINBOOT: unsupported inputs or exception level; firmware retained\\n");\n    return EFI_UNSUPPORTED;\n',
            '    Print (L"DARWINBOOT: unsupported inputs or exception level; firmware retained\\n");\n    DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG unsupported KextCount=%u DeviceTree=0x%lx CurrentEL=%u\\n",\n            (UINT32)Request->KextCount, (UINT64)(UINTN)Request->DeviceTree, (UINT32)(DarwinCurrentEl () >> 2)));\n    return EFI_UNSUPPORTED;\n',
        ),
    ]
    for old_part, new_part in replacements:
        assert text.count(old_part) == 1, f"anchor count {text.count(old_part)}: {old_part[:80]!r}"
        text = text.replace(old_part, new_part, 1)

    path.write_text(text, encoding="utf-8")
    return "patched"


def instrument_lzma(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    if "DARWINBOOT_FAIL_STEP_DIAG lzma sdk" in text:
        return "already patched"

    old = "  if (Recorded != DestinationSize) {\n    return EFI_INVALID_PARAMETER;\n  }\n"
    new = (
        '  DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG lzma header recorded=%lu destination=%lu source=%lu\\n",\n'
        "          (UINT64)Recorded, (UINT64)DestinationSize, (UINT64)SourceSize));\n"
        "  if (Recorded != DestinationSize) {\n    return EFI_INVALID_PARAMETER;\n  }\n"
    )
    assert text.count(old) == 1, "DarwinBootLzma header anchor not found"
    text = text.replace(old, new, 1)

    old2 = "  FreePool (Scratch);\n\n  if ((Result != SZ_OK) || (DecodedSize != DestinationSize)) {\n    return EFI_INVALID_PARAMETER;\n  }\n"
    new2 = (
        '  DEBUG ((DEBUG_ERROR, "DARWINBOOT_FAIL_STEP_DIAG lzma sdk result=%d status=%d decoded=%lu encoded=%lu recorded=%lu\\n",\n'
        "          (INT32)Result, (INT32)Status, (UINT64)DecodedSize, (UINT64)EncodedSize, (UINT64)Recorded));\n"
        "  FreePool (Scratch);\n\n  if ((Result != SZ_OK) || (DecodedSize != DestinationSize)) {\n    return EFI_INVALID_PARAMETER;\n  }\n"
    )
    assert text.count(old2) == 1, "DarwinBootLzma result anchor not found"
    text = text.replace(old2, new2, 1)

    path.write_text(text, encoding="utf-8")
    return "patched"


def reserve_actual_initrd_range() -> None:
    """Keep the DXE allocator out of the whole loader-initrd window.

    The live ABL initrd on this unit is 0xAF777000-0xB7FFE800, but the stock
    MemoryMapLib only reserves the upper 96 MiB (0xB2000000-0xB8000000).  The
    lower 64 MiB lives in the DXE Heap and gets allocated/overwritten before
    DarwinBoot can read the payload.  The project's board.toml already treats
    0xAE000000-0xB8000000 as the loader-initrd/UEFI-RtData/ABL-initrd window,
    so use the same boundary and shrink the low heap accordingly.
    """
    path = Path("uefi-uke/Platforms/Xiaomi/ukePkg/Library/MemoryMapLib/MemoryMapLib.c")
    text = path.read_text(encoding="utf-8")
    old_heap = '  {"DXE Heap", 0xA80C0000, 0x09F40000, AddMem, SYS_MEM, SYS_MEM_CAP, Conv, WRITE_BACK_XN},\n'
    new_heap = '  {"DXE Heap", 0xA80C0000, 0x05F40000, AddMem, SYS_MEM, SYS_MEM_CAP, Conv, WRITE_BACK_XN},\n'
    old_initrd = '  {"ABL initrd handoff", 0xB2000000, 0x06000000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},\n'
    new_initrd = '  {"ABL initrd handoff", 0xAE000000, 0x0A000000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},\n'
    if new_initrd in text:
        print("initrd reservation already widened to 0xAE000000-0xB8000000")
        return
    assert text.count(old_heap) == 1, "DXE Heap entry anchor not found"
    assert text.count(old_initrd) == 1, "ABL initrd handoff entry anchor not found"
    text = text.replace(old_heap, new_heap, 1)
    text = text.replace(old_initrd, new_initrd, 1)
    path.write_text(text, encoding="utf-8")
    print("initrd reservation widened to 0xAE000000-0xB8000000; DXE Heap shrunk to 0xA80C0000-0xAE000000")


def main() -> None:
    dsc = Path("uefi-uke/Platforms/Xiaomi/ukePkg/uke.dsc")
    text = dsc.read_text(encoding="utf-8")
    anchor = '  gUniXNUPkgTokenSpaceGuid.PcdUniXNUDeviceModel|"uke"\n'
    line = "  gUniXNUPkgTokenSpaceGuid.PcdUniXNUDebugLevel|0x80000000\n"
    if line not in text:
        assert anchor in text, "PcdUniXNUDeviceModel anchor not found"
        text = text.replace(anchor, anchor + line, 1)
        dsc.write_text(text, encoding="utf-8")
    print("PcdUniXNUDebugLevel=0x80000000 (DEBUG_ERROR)")

    for rel in (
        "UniXNU/package/DarwinBootPkg/Driver/DarwinBoot.c",
        "UniXNU/drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c",
    ):
        path = Path(rel)
        assert path.is_file(), f"missing {path}"
        print(f"{path}: {instrument_darwinboot(path)}")

    for rel in (
        "UniXNU/package/DarwinBootPkg/Driver/Lzma/DarwinBootLzma.c",
        "UniXNU/drivers/DarwinBoot/DarwinBootPkg/Driver/Lzma/DarwinBootLzma.c",
    ):
        path = Path(rel)
        assert path.is_file(), f"missing {path}"
        print(f"{path}: {instrument_lzma(path)}")

    reserve_actual_initrd_range()


if __name__ == "__main__":
    main()
