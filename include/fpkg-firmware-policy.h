#ifndef KSTUFF_FPKG_FIRMWARE_POLICY_H
#define KSTUFF_FPKG_FIRMWARE_POLICY_H

/* Standard builds stop at 13.60; the optional 14.x build stops at 14.42.
 * 14.22/14.23/14.40/14.42 use the alias-L2/DMA bootstrap; the far-write
 * aperture is only used through 14.10 (14.20 measured the same closed
 * aperture). The 14.40 A53 EL3-loader is identical to 14.23, and the 14.42
 * handlers used here are identical to 14.40 (live-dump verified). */
#ifndef FPKG_ENABLE_FW_14_PLUS
#define FPKG_ENABLE_FW_14_PLUS 0
#endif

#if FPKG_ENABLE_FW_14_PLUS
#define KSTUFF_FPKG_MAX_FIRMWARE 0x1442U
#else
#define KSTUFF_FPKG_MAX_FIRMWARE 0x1360U
#endif

#endif
