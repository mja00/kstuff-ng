#ifndef SHELLCORE_PATCHES_14_10
#define SHELLCORE_PATCHES_14_10

// Retail SceShellCore SHA-256: a781da501248afca3c8826488ffea3e6b30572b6a12645f6e73ffc3ebdda6af0
static struct shellcore_patch shellcore_patches_1410_retail[] = {
    {0xD54053, "\x52\xeb\xdc", 3},
    {0xD54032, "\xe8\x19\xf8\xff\xff\x58\xc3", 7},
    {0xD53836, "\xe9\x06\x00\x00\x00", 5},
    {0xD53841, "\x31\xc0\x50\xe8\x07\x00\x00\x00\x58\xc3", 10},
    {0x7D502A, "\xeb\x04", 2},
    {0x36ECA1, "\xeb\x04", 2},
    {0x36F071, "\xeb\x04", 2},
    {0x7F9063, "\xeb", 1}, // je 0x7F90AB; preserve the preceding cmp/setne/store
    {0x7DE895, "\x90\xe9", 2},
    {0x7F980F, "\xeb", 1},
    {0x7FBAB2, "\x9e\x01\x00\x00", 4},
    {0x251F31, "\xe8\x7a\xeb\x68\x00\x31\xc9\xff\xc1\xe9\xc4\xfe\xff\xff", 14},
    {0x251E03, "\x83\xf8\x02\x0f\x43\xc1\xe9\x0f\x09\x00\x00", 11}, // cmp eax, 2; cmovae eax, ecx; jmp 0x25271D
    {0x252300, "\xe9\x2c\xfc\xff\xff", 5},

    {0x81F660, "\xc3", 1}, // callback to sceRifManagerRegisterActivationCallback

    {0x18403B0, "\x31\xc0\xc3", 3}, // VR
    {0x18448E0, "\x31\xc0\xc3", 3}, // VR2 Update bypass
    {0x6995BA, "\x66\x90", 2}, // force getSceSysDirPath to take isDebuggerOrAppHomeLaunchedApp=1 path, by ArkSama
    {0x820ABD, "\xeb\x42", 2}, // preserve supplied launch-context title ID; skip override to 0x820B01
    {0xBF26BA, "\xeb", 1}, // fix trophies not unlocking in certain games
    {0xBCEDE3, "\xeb\x03", 2}, // disable game error message

    // Allow ps4_nongame_mini launches through the three category checks.
    {0x6CB7DD, "\xeb", 1}, // preLaunchCheck
    {0x6CBA72, "\xeb", 1}, // category check
    {0x6CBD39, "\xeb", 1}, // workspace category check
	
    {0x366E60, "\x90\xe9", 2}, // PS4 Disc Installer Patch 1
    {0x366EDA, "\x90\xe9", 2}, // PS5 Disc Installer Patch 1
    {0x366FDC, "\xeb", 1}, // PS4 PKG Installer Patch 1
    {0x3670B0, "\xeb", 1}, // PS5 PKG Installer Patch 1
    {0x3672D1, "\x90\xe9", 2}, // PS4 PKG Installer Patch 2
    {0x3673E2, "\x90\xe9", 2}, // PS5 PKG Installer Patch 2: near jbe -> nop/jmp 0x3674D9
    {0x36789A, "\x90\xe9", 2}, // PS4 PKG Installer Patch 3
    {0x36792D, "\x90\xe9", 2}, // PS5 PKG Installer Patch 3
    {0x7D3388, "\xeb", 1}, // PS4 PKG Installer Patch 4
    {0x7D70F2, "\xeb", 1}, // PS5 PKG Installer Patch 4
    {0x7DB700, "\x48\x31\xc0\xc3", 4}, // PKG Installer

    // Dumped FPKGs can carry trophy data that fails to install, which otherwise aborts the launch with 0x80a4000c.
    {0x7F9F2C, "\x31\xc0\x90\x90\x90\x90", 6}, // js 0x7FACA0; trophyCheck failure, first call site
    {0x820F5B, "\x90\x90", 2}, // js 0x820F64; trophyCheck failure, second call site
};

static struct shellcore_patch shellcore_patches_1410_testkit[] = {
};

static struct shellcore_patch shellcore_patches_1410_devkit[] = {
};

#endif // SHELLCORE_PATCHES_14_10
