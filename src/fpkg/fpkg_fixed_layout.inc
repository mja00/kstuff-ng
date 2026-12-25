/* Supported retail MSGBUF firmware layouts. Patch addresses remain the
 * fixed IO-regime VAs from fpkg_profiles.inc. The A53 worker translates them
 * with AT S1E1R; physical G6 placement is never inferred from ELF sizes. */
static const uint32_t fpkg_fixed_layout_firmwares[] = {
    0x09400000U,
    0x11600000U,
    0x12000000U, 0x12020000U, 0x12200000U, 0x12400000U,
    0x12600000U, 0x12700000U,
    0x13000000U, 0x13200000U, 0x13400000U, 0x13420000U,
    0x13600000U,
#if FPKG_ENABLE_FW_14_PLUS
    0x14000000U, 0x14100000U, 0x14200000U, 0x14220000U, 0x14230000U,
    0x14400000U, 0x14420000U,
#endif
};
