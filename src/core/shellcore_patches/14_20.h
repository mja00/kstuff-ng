#ifndef SHELLCORE_PATCHES_14_20
#define SHELLCORE_PATCHES_14_20

// Retail SceShellCore SHA-256: a4c8f8c6e1e09e3cb6def8e63199c3194ace60f23c63f11524ff73de3370cd22
static struct shellcore_patch shellcore_patches_1420_retail[] = {
    {0xD55003, "\x52\xeb\xdc", 3},
    {0xD54FE2, "\xe8\x19\xf8\xff\xff\x58\xc3", 7},
    {0xD547E6, "\xe9\x06\x00\x00\x00", 5},
    {0xD547F1, "\x31\xc0\x50\xe8\x07\x00\x00\x00\x58\xc3", 10},
    {0x7D501A, "\xeb\x04", 2},
    {0x36EAA1, "\xeb\x04", 2},
    {0x36EE71, "\xeb\x04", 2},
    {0x7F9053, "\xeb", 1}, // je 0x7F909B; preserve the preceding cmp/setne/store
    {0x7DE885, "\x90\xe9", 2},
    {0x7F97FF, "\xeb", 1},
    {0x7FBAA2, "\x9e\x01\x00\x00", 4},
    {0x251CB1, "\xe8\xea\xed\x68\x00\x31\xc9\xff\xc1\xe9\xc4\xfe\xff\xff", 14},
    {0x251B83, "\x83\xf8\x02\x0f\x43\xc1\xe9\xba\x08\x00\x00", 11}, // cmp eax, 2; cmovae eax, ecx; jmp 0x252448
    {0x25201E, "\xe9\x8e\xfc\xff\xff", 5},

    {0x81F650, "\xc3", 1}, // callback to sceRifManagerRegisterActivationCallback

    {0x1841630, "\x31\xc0\xc3", 3}, // VR
    {0x1845B60, "\x31\xc0\xc3", 3}, // VR2 Update bypass
    {0x6995BA, "\x66\x90", 2}, // force getSceSysDirPath to take isDebuggerOrAppHomeLaunchedApp=1 path, by ArkSama
    {0x820AAD, "\xeb\x42", 2}, // preserve supplied launch-context title ID; skip override to 0x820AF1
    {0xBF366A, "\xeb", 1}, // fix trophies not unlocking in certain games
    {0xBCFD93, "\xeb\x03", 2}, // disable game error message

    // Allow ps4_nongame_mini launches through the three category checks.
    {0x6CB7DD, "\xeb", 1}, // preLaunchCheck
    {0x6CBA72, "\xeb", 1}, // category check
    {0x6CBD39, "\xeb", 1}, // workspace category check

    {0x366C60, "\x90\xe9", 2}, // PS4 Disc Installer Patch 1
    {0x366CDA, "\x90\xe9", 2}, // PS5 Disc Installer Patch 1
    {0x366DDC, "\xeb", 1}, // PS4 PKG Installer Patch 1
    {0x366EB0, "\xeb", 1}, // PS5 PKG Installer Patch 1
    {0x3670D1, "\x90\xe9", 2}, // PS4 PKG Installer Patch 2
    {0x3671E2, "\x90\xe9", 2}, // PS5 PKG Installer Patch 2: near jbe -> nop/jmp 0x3672D9
    {0x36769A, "\x90\xe9", 2}, // PS4 PKG Installer Patch 3
    {0x36772D, "\x90\xe9", 2}, // PS5 PKG Installer Patch 3
    {0x7D3378, "\xeb", 1}, // PS4 PKG Installer Patch 4
    {0x7D70E2, "\xeb", 1}, // PS5 PKG Installer Patch 4
    {0x7DB6F0, "\x48\x31\xc0\xc3", 4}, // PKG Installer

    // Launch gate: ignore trophyCheck/trophyInstall failures, as on 14.23. Sites come from the 14.23 dump, so they are byte-guarded.
    {0x7F9F1C, "\x31\xc0\x90\x90\x90\x90", 6, "\x0f\x88\x6e\x0d\x00\x00\x4c\x8d\xbd\xe0\x7e\xff\xff", 13},
    {0x820F4B, "\x90\x90", 2, "\x78\x07\xb3\x01\xe9\xc2\x00\x00\x00", 9},
};

static struct shellcore_patch shellcore_patches_1420_testkit[] = {
};

static struct shellcore_patch shellcore_patches_1420_devkit[] = {
};

#endif // SHELLCORE_PATCHES_14_20