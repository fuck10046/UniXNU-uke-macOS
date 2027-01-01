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


if __name__ == "__main__":
    main()
