#ifndef SHELLCORE_PATCHES_14_40
#define SHELLCORE_PATCHES_14_40

static struct shellcore_patch shellcore_patches_1440_retail[] = {
    {0xd55093, "\x52\xeb\xdc", 3},
    {0xd55072, "\xe8\x19\xf8\xff\xff\x58\xc3", 7},
    {0xd54876, "\xe9\x06\x00\x00\x00", 5},
    {0xd54881, "\x31\xc0\x50\xe8\x07\x00\x00\x00\x58\xc3", 10},
    {0x7d50aa, "\xeb\x04", 2},
    {0x36eb31, "\xeb\x04", 2},
    {0x36ef01, "\xeb\x04", 2},
    {0x7f90e3, "\xeb", 1}, // je 0x7F909B; preserve the preceding cmp/setne/store
    {0x7de915, "\x90\xe9", 2},
    {0x7f988f, "\xeb", 1},
    {0x7fbb32, "\x9e\x01\x00\x00", 4},
    {0x251d41, "\xe8\xea\xed\x68\x00\x31\xc9\xff\xc1\xe9\xc4\xfe\xff\xff", 14},
    {0x251c13, "\x83\xf8\x02\x0f\x43\xc1\xe9\xba\x08\x00\x00", 11}, // cmp eax, 2; cmovae eax, ecx; jmp 0x2524d8
    {0x2520ae, "\xe9\x8e\xfc\xff\xff", 5},

    {0x81f6e0, "\xc3", 1}, // callback to sceRifManagerRegisterActivationCallback

    // NOTE: the SetEndTime expiry bypass (gate 0x80E405) is intentionally NOT
    // applied on 14.40. The offset is correct (unique cmp[rsi+0x7e]==0; je gate),
    // but blanket-forcing the no-expiry branch breaks 14.40's normal launch/mount
    // flow (ShadowMount hangs, games show "view product"). It is safe on 14.00
    // but not here; reintroduce only with a 14.40-specific, launch-safe approach.

    {0x18416a0, "\x31\xc0\xc3", 3}, // VR
    {0x1845bd0, "\x31\xc0\xc3", 3}, // VR2 Update bypass
    {0x69964a, "\x66\x90", 2}, // force getSceSysDirPath to take isDebuggerOrAppHomeLaunchedApp=1 path, by ArkSama
    {0x820b3d, "\xeb\x42", 2}, // preserve supplied launch-context title ID; skip override to 0x820B81
    {0xbf36fa, "\xeb", 1}, // fix trophies not unlocking in certain games
    {0xbcfe23, "\xeb\x03", 2}, // disable game error message

    // Allow ps4_nongame_mini launches through the three category checks.
    {0x6cb86d, "\xeb", 1}, // preLaunchCheck
    {0x6cbb02, "\xeb", 1}, // category check
    {0x6cbdc9, "\xeb", 1}, // workspace category check

    {0x366cf0, "\x90\xe9", 2}, // PS4 Disc Installer Patch 1
    {0x366d6a, "\x90\xe9", 2}, // PS5 Disc Installer Patch 1
    {0x366e6c, "\xeb", 1}, // PS4 PKG Installer Patch 1
    {0x366f40, "\xeb", 1}, // PS5 PKG Installer Patch 1
    {0x367161, "\x90\xe9", 2}, // PS4 PKG Installer Patch 2
    {0x367272, "\x90\xe9", 2}, // PS5 PKG Installer Patch 2
    {0x36772a, "\x90\xe9", 2}, // PS4 PKG Installer Patch 3
    {0x3677bd, "\x90\xe9", 2}, // PS5 PKG Installer Patch 3
    {0x7d3408, "\xeb", 1}, // PS4 PKG Installer Patch 4
    {0x7d7172, "\xeb", 1}, // PS5 PKG Installer Patch 4
    {0x7db780, "\x48\x31\xc0\xc3", 4}, // PKG Installer

    // Launch gate: ignore trophy recovery/install failures (e.g. invalid or
    // encrypted TRP/UCP in a dumped FPKG). Otherwise ShellCore's trophyCheck()
    // aborts PrepareProcessLaunchPkg with 0x80a4000c (HDD_DATA_CORRUPTED).
    {0x7f9fac, "\x31\xc0\x90\x90\x90\x90", 6}, // js -> xor eax,eax; nop4 (trophyCheck failure)
    {0x820fdb, "\x90\x90", 2}, // js -> nop2 (trophyInstall failure)
};

static struct shellcore_patch shellcore_patches_1440_testkit[] = {
};

static struct shellcore_patch shellcore_patches_1440_devkit[] = {
};

#endif // SHELLCORE_PATCHES_14_40
